// Package archive (governance F): one engagement, one file. Export zips
// every engine.* row that belongs to a task (discovered via the schema, so
// new tables join automatically) plus the task's traffic blobs, with a
// manifest carrying a SHA-256 per entry, an environment pin (binary build +
// worker image digest) and a deterministic replay digest (P11). Import
// verifies the manifest and hashes, refuses entries outside the manifest,
// and inserts the rows back (idempotent: existing rows are left alone).
package archive

import (
	"archive/zip"
	"bytes"
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"
)

// archiveFormatVersion is the manifest schema version written by Export.
// Version 0/1 manifests (pre-pin, pre-replay) remain importable.
const archiveFormatVersion = 2

// maxBlobBytes caps one traffic blob pulled into the archive (huge bodies
// are referenced-absent in the manifest instead of bloating the file).
const maxBlobBytes = 50 << 20

// Destination is where an archive lands. Local writes to the filesystem;
// any object store can implement the same two methods.
type Destination interface {
	Put(ctx context.Context, name string, r io.Reader) error
}

// LocalDestination writes files under dir.
type LocalDestination struct{ Dir string }

func (d LocalDestination) Put(_ context.Context, name string, r io.Reader) error {
	return writeLocal(d.Dir, name, r)
}

// ExportSummary reports one export.
type ExportSummary struct {
	TaskID         string            `json:"task_id"`
	Tables         map[string]int    `json:"tables"`
	Blobs          int               `json:"blobs"`
	Missing        []string          `json:"missing_blobs,omitempty"`
	Pin            Pin               `json:"pin"`
	ManifestSHA256 string            `json:"manifest_sha256"`
	ReplayDigest   string            `json:"replay_digest,omitempty"`
	Warnings       []string          `json:"warnings,omitempty"`
	Entries        map[string]string `json:"-"` // name -> sha256 (kept out of the JSON; the manifest carries it)
	Bytes          int64             `json:"-"`
	Duration       time.Duration     `json:"-"`
}

// manifest is the zip's inventory + integrity record (not itself hashed
// inside the zip; ExportSummary.ManifestSHA256 and replay --expect pin it
// externally).
type manifest struct {
	Version   int               `json:"version,omitempty"`
	TaskID    string            `json:"task_id"`
	CreatedAt time.Time         `json:"created_at"`
	Pin       Pin               `json:"pin"`
	Tables    map[string]int    `json:"tables"`
	Entries   map[string]string `json:"entries"` // name -> sha256
	Missing   []string          `json:"missing_blobs,omitempty"`
}

// Archiver exports/imports task archives against the engine schema.
type Archiver struct {
	DB    *sql.DB
	Blobs BlobGetter // the traffic blob dir (nil = blobs referenced-absent)
	// ImageRef is the worker image ref pinned into the archive. Empty falls
	// back to ZERQON_WORKER_IMAGE. ResolveImage defaults to DockerImageDigest.
	ImageRef     string
	ResolveImage func(ctx context.Context, ref string) (string, error)
}

// BlobGetter reads one traffic blob by key.
type BlobGetter interface {
	Get(key string) ([]byte, error)
}

// tablesForTask discovers every engine.* table carrying a task_id column -
// the schema is the contract, so migrations that add tables join exports
// automatically.
func (a *Archiver) tablesForTask(ctx context.Context) ([]string, error) {
	rows, err := a.DB.QueryContext(ctx, `
SELECT table_name FROM information_schema.columns
WHERE table_schema='engine' AND column_name='task_id'
ORDER BY table_name`)
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()
	var out []string
	for rows.Next() {
		var t string
		if err := rows.Scan(&t); err != nil {
			return nil, err
		}
		if !validTableName(t) {
			continue
		}
		out = append(out, t)
	}
	return out, rows.Err()
}

// taskTarget reads the task row's target for the pin (best-effort).
func (a *Archiver) taskTarget(ctx context.Context, taskID string) string {
	var target sql.NullString
	if err := a.DB.QueryRowContext(ctx, `SELECT target FROM engine.tasks WHERE id = $1`, taskID).Scan(&target); err != nil {
		return ""
	}
	return target.String
}

// Export writes the task's archive zip to w.
func (a *Archiver) Export(ctx context.Context, taskID string, w io.Writer) (*ExportSummary, error) {
	if _, err := uuidParse(taskID); err != nil {
		return nil, fmt.Errorf("archive: task id must be a UUID")
	}
	tables, err := a.tablesForTask(ctx)
	if err != nil {
		return nil, err
	}
	pin, warnings := a.collectPin(ctx, a.taskTarget(ctx, taskID))
	sum := &ExportSummary{TaskID: taskID, Pin: pin, Warnings: warnings,
		Tables: map[string]int{}, Entries: map[string]string{}}
	start := time.Now()

	zw := zip.NewWriter(w)
	writeEntry := func(name string, data []byte) error {
		sum.Entries[name] = hashBytes(data)
		sum.Bytes += int64(len(data))
		fw, err := zw.Create(name)
		if err != nil {
			return err
		}
		_, err = fw.Write(data)
		return err
	}

	// Per-table dumps: every row as canonical JSON, one line each, sorted
	// so the dump is deterministic across exports of unchanged state.
	tableLines := map[string][]string{}
	for _, t := range tables {
		rows, err := a.DB.QueryContext(ctx,
			fmt.Sprintf(`SELECT to_jsonb(t) FROM engine."%s" t WHERE t.task_id = $1`, t), taskID)
		if err != nil {
			return nil, fmt.Errorf("archive: dump %s: %w", t, err)
		}
		var lines []string
		for rows.Next() {
			var obj []byte
			if err := rows.Scan(&obj); err != nil {
				_ = rows.Close()
				return nil, err
			}
			c, err := canonicalJSONLine(obj)
			if err != nil {
				_ = rows.Close()
				return nil, fmt.Errorf("archive: canonicalize %s row: %w", t, err)
			}
			lines = append(lines, string(c))
		}
		_ = rows.Close()
		if err := rows.Err(); err != nil {
			return nil, err
		}
		sort.Strings(lines)
		sum.Tables[t] = len(lines)
		tableLines[t] = lines
		if len(lines) > 0 {
			name := "tables/" + t + ".jsonl"
			if err := writeEntry(name, []byte(strings.Join(lines, "\n")+"\n")); err != nil {
				return nil, err
			}
		}
	}

	// Traffic blobs: referenced by the task's traffic_index rows.
	blobKeys, missing := a.taskBlobs(ctx, taskID)
	sort.Strings(blobKeys)
	blobSHA := map[string]string{}
	for _, key := range blobKeys {
		if !validBlobKey(key) {
			missing = append(missing, key+" (unsafe blob key)")
			continue
		}
		if a.Blobs == nil {
			missing = append(missing, key)
			continue
		}
		data, err := a.Blobs.Get(key)
		if err != nil {
			missing = append(missing, key)
			continue
		}
		if len(data) > maxBlobBytes {
			missing = append(missing, key+" (exceeds the blob cap)")
			continue
		}
		if err := writeEntry("blobs/"+key, data); err != nil {
			return nil, err
		}
		blobSHA[key] = hashBytes(data)
		sum.Blobs++
	}
	sum.Missing = missing

	// Deterministic replay document (P11): recomputable from the archived
	// rows and blobs, so replay can prove it recomputed the same engagement.
	doc, err := makeReplayDoc(taskID, pin, tableLines, blobSHA)
	if err != nil {
		return nil, err
	}
	docJSON, err := json.MarshalIndent(doc, "", "  ")
	if err != nil {
		return nil, err
	}
	if err := writeEntry("replay.json", docJSON); err != nil {
		return nil, err
	}
	sum.ReplayDigest = doc.Digest

	// Manifest last (it hashes everything above).
	mf, err := json.MarshalIndent(manifest{
		Version: archiveFormatVersion, TaskID: taskID, CreatedAt: time.Now().UTC(),
		Pin: pin, Tables: sum.Tables, Entries: sum.Entries, Missing: sum.Missing,
	}, "", "  ")
	if err != nil {
		return nil, err
	}
	fw, err := zw.Create("manifest.json")
	if err != nil {
		return nil, err
	}
	if _, err := fw.Write(mf); err != nil {
		return nil, err
	}
	sum.ManifestSHA256 = hashBytes(mf)
	sum.Bytes += int64(len(mf))
	if err := zw.Close(); err != nil {
		return nil, err
	}
	sum.Duration = time.Since(start)
	return sum, nil
}

// taskBlobs lists the traffic blob keys the task's index rows reference.
func (a *Archiver) taskBlobs(ctx context.Context, taskID string) (keys []string, missing []string) {
	rows, err := a.DB.QueryContext(ctx, `
SELECT COALESCE(req_blob,''), COALESCE(resp_blob,'') FROM engine.traffic_index WHERE task_id=$1`, taskID)
	if err != nil {
		return nil, []string{"traffic_index: " + err.Error()}
	}
	defer func() { _ = rows.Close() }()
	seen := map[string]bool{}
	for rows.Next() {
		var reqBlob, respBlob string
		if err := rows.Scan(&reqBlob, &respBlob); err != nil {
			continue
		}
		for _, k := range []string{reqBlob, respBlob} {
			if k == "" || seen[k] {
				continue
			}
			seen[k] = true
			keys = append(keys, k)
		}
	}
	return keys, missing
}

// ImportSummary reports one import.
type ImportSummary struct {
	TaskID         string         `json:"task_id"`
	Tables         map[string]int `json:"tables"`
	Skipped        int            `json:"skipped"`
	Errors         []string       `json:"errors,omitempty"`
	Blobs          int            `json:"blobs"`
	ManifestSHA256 string         `json:"manifest_sha256"`
	Duration       time.Duration  `json:"-"`
}

// archiveView is a zip whose manifest has been verified against every
// entry. read() re-opens individual entries on demand so large archives
// are never materialized all at once.
type archiveView struct {
	zr          *zip.Reader
	files       map[string]*zip.File
	mf          manifest
	manifestSHA string
}

// openArchive validates the zip structure, the manifest, and every entry
// hash. It refuses duplicate names, unlisted entries (a hidden payload),
// path-like entry names, and oversized expansions (zip bomb).
func openArchive(data []byte) (*archiveView, error) {
	zr, err := zip.NewReader(bytes.NewReader(data), int64(len(data)))
	if err != nil {
		return nil, fmt.Errorf("archive: open zip: %w", err)
	}
	v := &archiveView{zr: zr, files: map[string]*zip.File{}}
	for _, f := range zr.File {
		if f.FileInfo().IsDir() || strings.HasSuffix(f.Name, "/") {
			continue // directory markers carry no data
		}
		if _, dup := v.files[f.Name]; dup {
			return nil, fmt.Errorf("archive: duplicate entry %q", f.Name)
		}
		if !safeEntryName(f.Name) {
			return nil, fmt.Errorf("archive: unsafe entry name %q", f.Name)
		}
		v.files[f.Name] = f
	}
	mfFile, ok := v.files["manifest.json"]
	if !ok {
		return nil, fmt.Errorf("archive: no manifest.json in the archive")
	}
	mfBytes, err := readZipLimited(mfFile, 16<<20)
	if err != nil {
		return nil, err
	}
	if err := json.Unmarshal(mfBytes, &v.mf); err != nil {
		return nil, fmt.Errorf("archive: parse manifest.json: %w", err)
	}
	v.manifestSHA = hashBytes(mfBytes)
	if _, err := uuidParse(v.mf.TaskID); err != nil {
		return nil, fmt.Errorf("archive: manifest task_id is not a UUID")
	}
	if v.mf.Version > archiveFormatVersion {
		return nil, fmt.Errorf("archive: format version %d is newer than this binary supports (%d)", v.mf.Version, archiveFormatVersion)
	}
	if _, bad := v.mf.Entries["manifest.json"]; bad {
		return nil, fmt.Errorf("archive: manifest lists itself in entries")
	}
	// Every non-manifest zip entry must be listed, and every listed entry
	// must exist and match its hash.
	for name := range v.files {
		if name == "manifest.json" {
			continue
		}
		if _, ok := v.mf.Entries[name]; !ok {
			return nil, fmt.Errorf("archive: unlisted entry %q (not covered by the manifest)", name)
		}
	}
	var total int64
	names := make([]string, 0, len(v.mf.Entries))
	for name := range v.mf.Entries {
		names = append(names, name)
	}
	sort.Strings(names)
	for _, name := range names {
		if !allowedEntryName(name) {
			return nil, fmt.Errorf("archive: refused manifest entry %q (not a table, blob or replay entry)", name)
		}
		f, ok := v.files[name]
		if !ok {
			return nil, fmt.Errorf("archive: manifest entry %s missing from the zip", name)
		}
		// Stream the entry through the hash to enforce the decompressed
		// cap without retaining the payload.
		if f.UncompressedSize64 > uint64(maxEntryBytes) {
			return nil, fmt.Errorf("archive: entry %s exceeds the %d-byte cap", name, maxEntryBytes)
		}
		rc, err := f.Open()
		if err != nil {
			return nil, err
		}
		h := sha256.New()
		n, err := io.Copy(h, io.LimitReader(rc, maxEntryBytes+1))
		if err == nil && n > maxEntryBytes {
			err = fmt.Errorf("archive: entry %s exceeds the %d-byte cap", name, maxEntryBytes)
		}
		closeErr := rc.Close()
		if err == nil {
			err = closeErr
		}
		if err != nil {
			return nil, err
		}
		total += n
		if total > maxTotalExpanded {
			return nil, fmt.Errorf("archive: expanded size exceeds the %d-byte cap", maxTotalExpanded)
		}
		if fmt.Sprintf("%x", h.Sum(nil)) != v.mf.Entries[name] {
			return nil, fmt.Errorf("archive: %s failed its SHA-256 check (archive corrupt or tampered)", name)
		}
	}
	return v, nil
}

// read returns one verified entry's bytes with a bounded read.
func (v *archiveView) read(name string) ([]byte, error) {
	f, ok := v.files[name]
	if !ok {
		return nil, fmt.Errorf("archive: entry %s missing", name)
	}
	return readZipLimited(f, maxEntryBytes)
}

func safeEntryName(name string) bool {
	if name == "" || strings.HasPrefix(name, "/") || strings.HasPrefix(name, `\`) {
		return false
	}
	if strings.Contains(name, "..") || strings.Contains(name, `\`) || strings.ContainsRune(name, 0) {
		return false
	}
	return true
}

func allowedEntryName(name string) bool {
	switch {
	case name == "replay.json":
		return true
	case strings.HasPrefix(name, "tables/") && strings.HasSuffix(name, ".jsonl"):
		t := strings.TrimSuffix(strings.TrimPrefix(name, "tables/"), ".jsonl")
		return validTableName(t)
	case strings.HasPrefix(name, "blobs/"):
		return validBlobKey(strings.TrimPrefix(name, "blobs/"))
	default:
		return false
	}
}

// Import verifies the manifest hashes, then inserts every dumped row back.
// Existing rows are left untouched (the engine schema's keys decide), so an
// import over the same task is idempotent for keyed tables.
func (a *Archiver) Import(ctx context.Context, r io.Reader) (*ImportSummary, error) {
	start := time.Now()
	// The zip reader needs ReaderAt; buffer the archive (bounded - a 2 GiB
	// archive is an operator error, refuse before eating the RAM).
	data, err := io.ReadAll(io.LimitReader(r, maxImportBytes+1))
	if err != nil {
		return nil, err
	}
	if int64(len(data)) > maxImportBytes {
		return nil, fmt.Errorf("archive: exceeds the %d-byte import cap", maxImportBytes)
	}
	v, err := openArchive(data)
	if err != nil {
		return nil, err
	}
	mf := v.mf
	sum := &ImportSummary{TaskID: mf.TaskID, Tables: map[string]int{}, ManifestSHA256: v.manifestSHA}

	// Table names are checked against the live engine schema before being
	// interpolated into SQL: a tampered manifest cannot name an arbitrary
	// relation or inject SQL.
	allowed, err := a.tablesForTask(ctx)
	if err != nil {
		return nil, err
	}
	allowedSet := map[string]bool{}
	for _, t := range allowed {
		allowedSet[t] = true
	}

	// Rows back in, table by table (manifest entry order is sorted).
	names := make([]string, 0, len(mf.Entries))
	for name := range mf.Entries {
		names = append(names, name)
	}
	sort.Strings(names)
	for _, name := range names {
		if !strings.HasPrefix(name, "tables/") || !strings.HasSuffix(name, ".jsonl") {
			continue
		}
		table := strings.TrimSuffix(strings.TrimPrefix(name, "tables/"), ".jsonl")
		if !allowedSet[table] {
			sum.Errors = append(sum.Errors, fmt.Sprintf("%s: table is not an engine task table; refused", table))
			continue
		}
		data, err := v.read(name)
		if err != nil {
			return nil, err
		}
		inserted, skipped, errs := a.importTable(ctx, table, data)
		sum.Tables[table] = inserted
		sum.Skipped += skipped
		sum.Errors = append(sum.Errors, errs...)
	}

	// Blobs back into the blob store.
	if a.Blobs != nil {
		for _, bname := range names {
			if !strings.HasPrefix(bname, "blobs/") {
				continue
			}
			key := strings.TrimPrefix(bname, "blobs/")
			if !validBlobKey(key) {
				return nil, fmt.Errorf("archive: refused unsafe blob key %q", key)
			}
			data, err := v.read(bname)
			if err != nil {
				return nil, err
			}
			if err := a.putBlob(key, data); err == nil {
				sum.Blobs++
			}
		}
	}
	sum.Duration = time.Since(start)
	return sum, nil
}

// importTable inserts every JSON line via jsonb_populate_record - the
// schema types the values, so nothing is hand-converted.
func (a *Archiver) importTable(ctx context.Context, table string, data []byte) (inserted, skipped int, errs []string) {
	for _, line := range strings.Split(strings.TrimSpace(string(data)), "\n") {
		if strings.TrimSpace(line) == "" {
			continue
		}
		res, err := a.DB.ExecContext(ctx,
			fmt.Sprintf(`INSERT INTO engine."%s" SELECT * FROM jsonb_populate_record(NULL::engine."%s", $1)
ON CONFLICT DO NOTHING`, table, table), line)
		if err != nil {
			skipped++
			errs = append(errs, fmt.Sprintf("%s: %s", table, truncateStr(err.Error(), 160)))
			continue
		}
		if n, _ := res.RowsAffected(); n > 0 {
			inserted += int(n)
		} else {
			skipped++ // already present: the idempotent re-import case
		}
	}
	return inserted, skipped, errs
}

func hashBytes(b []byte) string {
	h := sha256.Sum256(b)
	return fmt.Sprintf("%x", h)
}

// CopyTo pushes an already-written archive file through a Destination
// (the cold-storage seam: LocalDestination today, object stores by
// implementing Put).
func CopyTo(ctx context.Context, path string, dest Destination) error {
	if dest == nil {
		return fmt.Errorf("archive: no destination for %s", path)
	}
	f, err := os.Open(path)
	if err != nil {
		return err
	}
	defer func() { _ = f.Close() }()
	return dest.Put(ctx, filepath.Base(path), f)
}

// DestinationFor resolves a destination URI. "s3://bucket/prefix" builds
// the dependency-free SigV4 destination (s3.go); the endpoint and
// credentials come from the environment - an archive URI never carries a
// secret.
func DestinationFor(uri string) Destination {
	if strings.HasPrefix(uri, "s3://") {
		return s3FromURI(uri)
	}
	return LocalDestination{Dir: uri}
}

// s3FromURI reads the S3 connection from the environment: ZERQON_S3_ENDPOINT
// (required - the URI alone does not say which store this is: AWS, R2 and
// MinIO all speak s3://), ZERQON_S3_ACCESS_KEY_ID + ZERQON_S3_SECRET_ACCESS_KEY
// (required), ZERQON_S3_REGION (empty = us-east-1 signing default) and
// ZERQON_S3_USE_PATH_STYLE ("1"/"true" for MinIO). Missing pieces return
// the honest refusal with the env vars named.
func s3FromURI(uri string) Destination {
	rest := strings.TrimPrefix(uri, "s3://")
	bucket, prefix, _ := strings.Cut(rest, "/")
	endpoint := os.Getenv("ZERQON_S3_ENDPOINT")
	access := os.Getenv("ZERQON_S3_ACCESS_KEY_ID")
	secret := os.Getenv("ZERQON_S3_SECRET_ACCESS_KEY")
	if bucket == "" || endpoint == "" || access == "" || secret == "" {
		return s3Refused{uri: uri}
	}
	pathStyle := os.Getenv("ZERQON_S3_USE_PATH_STYLE") == "1" ||
		strings.EqualFold(os.Getenv("ZERQON_S3_USE_PATH_STYLE"), "true")
	return NewS3Destination(endpoint, bucket, os.Getenv("ZERQON_S3_REGION"), access, secret, prefix, pathStyle)
}

type s3Refused struct{ uri string }

func (s s3Refused) Put(context.Context, string, io.Reader) error {
	return fmt.Errorf("archive: %s - set ZERQON_S3_ENDPOINT, ZERQON_S3_ACCESS_KEY_ID and ZERQON_S3_SECRET_ACCESS_KEY to use an S3 destination (ZERQON_S3_REGION optional; ZERQON_S3_USE_PATH_STYLE=1 for MinIO)", s.uri)
}

func truncateStr(s string, n int) string {
	if len(s) <= n {
		return s
	}
	return s[:n] + "…"
}

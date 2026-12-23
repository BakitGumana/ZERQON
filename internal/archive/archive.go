// Package archive (governance F): one engagement, one file. Export zips
// every engine.* row that belongs to a task (discovered via the schema, so
// new tables join automatically) plus the task's traffic blobs, with a
// manifest carrying a SHA-256 per entry. Import verifies the hashes and
// inserts the rows back (idempotent: existing rows are left alone).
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
	"strings"
	"time"
)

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
	TaskID   string            `json:"task_id"`
	Tables   map[string]int    `json:"tables"`
	Blobs    int               `json:"blobs"`
	Missing  []string          `json:"missing_blobs,omitempty"`
	Entries  map[string]string `json:"-"` // name → sha256 (kept out of the JSON; the manifest carries it)
	Bytes    int64             `json:"-"`
	Duration time.Duration     `json:"-"`
}

// manifest is the zip's first entry: integrity + inventory.
type manifest struct {
	TaskID    string            `json:"task_id"`
	CreatedAt time.Time         `json:"created_at"`
	Tables    map[string]int    `json:"tables"`
	Entries   map[string]string `json:"entries"` // name → sha256
	Missing   []string          `json:"missing_blobs,omitempty"`
}

// Archiver exports/imports task archives against the engine schema.
type Archiver struct {
	DB    *sql.DB
	Blobs BlobGetter // the traffic blob dir (nil = blobs referenced-absent)
}

// BlobGetter reads one traffic blob by key.
type BlobGetter interface {
	Get(key string) ([]byte, error)
}

// tablesForTask discovers every engine.* table carrying a task_id column —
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
		out = append(out, t)
	}
	return out, rows.Err()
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
	sum := &ExportSummary{TaskID: taskID, Tables: map[string]int{}, Entries: map[string]string{}}
	start := time.Now()

	zw := zip.NewWriter(w)
	writeEntry := func(name string, data []byte) error {
		sum.Entries[name] = hashBytes(data)
		fw, err := zw.Create(name)
		if err != nil {
			return err
		}
		_, err = fw.Write(data)
		return err
	}

	// Per-table dumps: every row as a JSON object, one line each.
	for _, t := range tables {
		rows, err := a.DB.QueryContext(ctx,
			fmt.Sprintf(`SELECT to_jsonb(t) FROM engine."%s" t WHERE t.task_id = $1`, t), taskID)
		if err != nil {
			return nil, fmt.Errorf("archive: dump %s: %w", t, err)
		}
		var buf strings.Builder
		count := 0
		for rows.Next() {
			var obj []byte
			if err := rows.Scan(&obj); err != nil {
				_ = rows.Close()
				return nil, err
			}
			buf.Write(obj)
			buf.WriteByte('\n')
			count++
		}
		_ = rows.Close()
		if err := rows.Err(); err != nil {
			return nil, err
		}
		sum.Tables[t] = count
		if count > 0 {
			name := "tables/" + t + ".jsonl"
			if err := writeEntry(name, []byte(buf.String())); err != nil {
				return nil, err
			}
		}
	}

	// Traffic blobs: referenced by the task's traffic_index rows.
	blobKeys, missing := a.taskBlobs(ctx, taskID)
	for _, key := range blobKeys {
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
		name := "blobs/" + sanitize(key)
		if err := writeEntry(name, data); err != nil {
			return nil, err
		}
		sum.Blobs++
	}
	sum.Missing = missing

	// Manifest last (it hashes everything above).
	mf, _ := json.MarshalIndent(manifest{
		TaskID: taskID, CreatedAt: time.Now().UTC(),
		Tables: sum.Tables, Entries: sum.Entries, Missing: sum.Missing,
	}, "", "  ")
	if err := writeEntry("manifest.json", mf); err != nil {
		return nil, err
	}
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
	TaskID   string         `json:"task_id"`
	Tables   map[string]int `json:"tables"`
	Skipped  int            `json:"skipped"`
	Errors   []string       `json:"errors,omitempty"`
	Blobs    int            `json:"blobs"`
	Duration time.Duration  `json:"-"`
}

// Import verifies the manifest hashes, then inserts every dumped row back.
// Existing rows are left untouched (the engine schema's keys decide), so an
// import over the same task is idempotent for keyed tables.
func (a *Archiver) Import(ctx context.Context, r io.Reader) (*ImportSummary, error) {
	start := time.Now()
	// The zip reader needs ReaderAt; buffer the archive (bounded — a 2 GiB
	// archive is an operator error, refuse before eating the RAM).
	data, err := io.ReadAll(io.LimitReader(r, 2<<30+1))
	if err != nil {
		return nil, err
	}
	if len(data) > 2<<30 {
		return nil, fmt.Errorf("archive: exceeds the 2 GiB import cap")
	}
	zr, err := zip.NewReader(bytes.NewReader(data), int64(len(data)))
	if err != nil {
		return nil, fmt.Errorf("archive: open zip: %w", err)
	}
	files := map[string]*zip.File{}
	for _, f := range zr.File {
		files[f.Name] = f
	}
	mfFile, ok := files["manifest.json"]
	if !ok {
		return nil, fmt.Errorf("archive: no manifest.json in the archive")
	}
	var mf manifest
	if err := readJSON(mfFile, &mf); err != nil {
		return nil, err
	}
	// Integrity first: every entry in the manifest must match its hash.
	for name, want := range mf.Entries {
		f, ok := files[name]
		if !ok {
			return nil, fmt.Errorf("archive: manifest entry %s missing from the zip", name)
		}
		data, err := readZip(f)
		if err != nil {
			return nil, err
		}
		if hashBytes(data) != want {
			return nil, fmt.Errorf("archive: %s failed its SHA-256 check (archive corrupt or tampered)", name)
		}
	}
	sum := &ImportSummary{TaskID: mf.TaskID, Tables: map[string]int{}}

	// Rows back in, table by table.
	for name, want := range mf.Entries {
		if !strings.HasPrefix(name, "tables/") || !strings.HasSuffix(name, ".jsonl") {
			continue
		}
		table := strings.TrimSuffix(strings.TrimPrefix(name, "tables/"), ".jsonl")
		data, err := readZip(files[name])
		if err != nil {
			return nil, err
		}
		inserted, skipped, errs := a.importTable(ctx, table, data)
		sum.Tables[table] = inserted
		sum.Skipped += skipped
		sum.Errors = append(sum.Errors, errs...)
		_ = want
	}

	// Blobs back into the blob store.
	if a.Blobs != nil {
		for bname := range mf.Entries {
			if !strings.HasPrefix(bname, "blobs/") {
				continue
			}
			data, err := readZip(files[bname])
			if err != nil {
				return nil, err
			}
			if err := a.putBlob(strings.TrimPrefix(bname, "blobs/"), data); err == nil {
				sum.Blobs++
			}
		}
	}
	sum.Duration = time.Since(start)
	return sum, nil
}

// importTable inserts every JSON line via jsonb_populate_record — the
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
// credentials come from the environment — an archive URI never carries a
// secret.
func DestinationFor(uri string) Destination {
	if strings.HasPrefix(uri, "s3://") {
		return s3FromURI(uri)
	}
	return LocalDestination{Dir: uri}
}

// s3FromURI reads the S3 connection from the environment:
// ZERQON_S3_ENDPOINT (required — the URI alone does not say which store
// this is: AWS, R2 and MinIO all speak s3://), ZERQON_S3_ACCESS_KEY_ID +
// ZERQON_S3_SECRET_ACCESS_KEY (required), ZERQON_S3_REGION (empty =
// us-east-1 signing default) and ZERQON_S3_USE_PATH_STYLE ("1"/"true" for
// MinIO). Missing pieces return the honest refusal with the env vars named.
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
	return fmt.Errorf("archive: %s — set ZERQON_S3_ENDPOINT, ZERQON_S3_ACCESS_KEY_ID and ZERQON_S3_SECRET_ACCESS_KEY to use an S3 destination (ZERQON_S3_REGION optional; ZERQON_S3_USE_PATH_STYLE=1 for MinIO)", s.uri)
}

func truncateStr(s string, n int) string {
	if len(s) <= n {
		return s
	}
	return s[:n] + "…"
}

func sanitize(key string) string {
	return strings.NewReplacer("/", "_", "\\", "_", "..", "_").Replace(key)
}

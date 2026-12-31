package archive

// Deterministic engagement replay (P11): an archive is a self-contained
// engagement record - every engine row, every traffic blob, the binary
// build, and the pinned worker image digest. Replay does not call a model
// and sends nothing to any target: it re-verifies every manifest hash,
// re-derives the canonical engagement digest (tables, traces, traffic
// exchanges and their blobs) from the raw archived rows, compares it to the
// digest recorded at export time, and checks that the pinned worker image
// still resolves to the same immutable digest locally.
//
// Any drift - a modified row, a swapped blob, a rebuilt image under the
// same tag, a tampered manifest/replay document - fails the replay.

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"os"
	"sort"
	"strings"
	"time"
)

const replayDocVersion = 1

type replayTable struct {
	Rows   int    `json:"rows"`
	SHA256 string `json:"sha256"`
}

type replayExchange struct {
	ID         string `json:"id"`
	IntentID   string `json:"intent_id,omitempty"`
	Method     string `json:"method"`
	URL        string `json:"url"`
	Status     int    `json:"status"`
	StartedAt  string `json:"started_at"`
	ReqBlob    string `json:"req_blob,omitempty"`
	RespBlob   string `json:"resp_blob,omitempty"`
	ReqSHA256  string `json:"req_sha256,omitempty"`
	RespSHA256 string `json:"resp_sha256,omitempty"`
}

type replayTrace struct {
	ID            string `json:"id"`
	IntentID      string `json:"intent_id,omitempty"`
	Step          int    `json:"step"`
	Role          string `json:"role"`
	Kind          string `json:"kind"`
	Tool          string `json:"tool,omitempty"`
	CreatedAt     string `json:"created_at"`
	PayloadSHA256 string `json:"payload_sha256,omitempty"`
}

// replayDoc is replay.json: the engagement's deterministic digest record.
type replayDoc struct {
	Version   int                    `json:"version"`
	TaskID    string                 `json:"task_id"`
	Pin       Pin                    `json:"pin"`
	Tables    map[string]replayTable `json:"tables"`
	Exchanges []replayExchange       `json:"exchanges"`
	Traces    []replayTrace          `json:"traces"`
	Digest    string                 `json:"digest"`
}

// makeReplayDoc derives the canonical replay document from raw archived
// table rows (already canonical JSON lines) and blob hashes.
func makeReplayDoc(taskID string, pin Pin, tableLines map[string][]string, blobSHA map[string]string) (replayDoc, error) {
	doc := replayDoc{
		Version:   replayDocVersion,
		TaskID:    taskID,
		Pin:       pin,
		Tables:    map[string]replayTable{},
		Exchanges: []replayExchange{},
		Traces:    []replayTrace{},
	}
	tableNames := make([]string, 0, len(tableLines))
	for t, lines := range tableLines {
		if len(lines) == 0 {
			continue
		}
		tableNames = append(tableNames, t)
	}
	sort.Strings(tableNames)
	for _, t := range tableNames {
		lines := tableLines[t]
		body := []byte(strings.Join(lines, "\n") + "\n")
		doc.Tables[t] = replayTable{Rows: len(lines), SHA256: hashBytes(body)}
	}

	if lines := tableLines["traces"]; len(lines) > 0 {
		for _, line := range lines {
			m, err := decodeJSONLine(line)
			if err != nil {
				return replayDoc{}, fmt.Errorf("archive: replay traces row: %w", err)
			}
			tr := replayTrace{
				ID:        strField(m, "id"),
				IntentID:  strField(m, "intent_id"),
				Step:      intField(m, "step"),
				Role:      strField(m, "role"),
				Kind:      strField(m, "kind"),
				Tool:      strField(m, "tool"),
				CreatedAt: strField(m, "created_at"),
			}
			if payload, ok := m["payload"]; ok && payload != nil {
				pb, err := json.Marshal(payload)
				if err != nil {
					return replayDoc{}, fmt.Errorf("archive: replay traces payload: %w", err)
				}
				tr.PayloadSHA256 = hashBytes(pb)
			}
			doc.Traces = append(doc.Traces, tr)
		}
		sort.SliceStable(doc.Traces, func(i, j int) bool {
			return timeKeyLess(doc.Traces[i].CreatedAt, doc.Traces[i].ID, doc.Traces[j].CreatedAt, doc.Traces[j].ID)
		})
	}

	if lines := tableLines["traffic_index"]; len(lines) > 0 {
		for _, line := range lines {
			m, err := decodeJSONLine(line)
			if err != nil {
				return replayDoc{}, fmt.Errorf("archive: replay traffic_index row: %w", err)
			}
			ex := replayExchange{
				ID:        strField(m, "id"),
				IntentID:  strField(m, "intent_id"),
				Method:    strField(m, "method"),
				URL:       strField(m, "url"),
				Status:    intField(m, "status"),
				StartedAt: strField(m, "started_at"),
				ReqBlob:   strField(m, "req_blob"),
				RespBlob:  strField(m, "resp_blob"),
			}
			if ex.ReqBlob != "" {
				ex.ReqSHA256 = blobSHA[ex.ReqBlob]
			}
			if ex.RespBlob != "" {
				ex.RespSHA256 = blobSHA[ex.RespBlob]
			}
			doc.Exchanges = append(doc.Exchanges, ex)
		}
		sort.SliceStable(doc.Exchanges, func(i, j int) bool {
			return timeKeyLess(doc.Exchanges[i].StartedAt, doc.Exchanges[i].ID, doc.Exchanges[j].StartedAt, doc.Exchanges[j].ID)
		})
	}
	doc.Digest = replayDocDigest(doc)
	return doc, nil
}

// replayDocDigest hashes the canonical JSON of the document without its
// Digest field.
func replayDocDigest(doc replayDoc) string {
	cp := doc
	cp.Digest = ""
	b, _ := json.Marshal(cp)
	h := sha256.Sum256(b)
	return fmt.Sprintf("%x", h)
}

func decodeJSONLine(line string) (map[string]any, error) {
	dec := json.NewDecoder(strings.NewReader(line))
	dec.UseNumber()
	var m map[string]any
	if err := dec.Decode(&m); err != nil {
		return nil, err
	}
	return m, nil
}

func strField(m map[string]any, key string) string {
	if v, ok := m[key]; ok {
		if s, ok := v.(string); ok {
			return s
		}
	}
	return ""
}

func intField(m map[string]any, key string) int {
	switch v := m[key].(type) {
	case json.Number:
		if n, err := v.Int64(); err == nil {
			return int(n)
		}
	case float64:
		return int(v)
	}
	return 0
}

// timeKeyLess orders records by parsed timestamp, falling back to the raw
// string, then by id - the same ordering makeReplayDoc uses at export and
// replay time.
func timeKeyLess(aStr, aID, bStr, bID string) bool {
	at, aErr := time.Parse(time.RFC3339Nano, aStr)
	bt, bErr := time.Parse(time.RFC3339Nano, bStr)
	switch {
	case aErr == nil && bErr == nil:
		if !at.Equal(bt) {
			return at.Before(bt)
		}
	case aErr != nil || bErr != nil:
		if aStr != bStr {
			return aStr < bStr
		}
	}
	return aID < bID
}

// ReplayOptions controls archive replay verification.
type ReplayOptions struct {
	// ImageRef overrides the image reference resolved locally (default: the
	// archive's pinned WorkerImage ref). The resolved digest still has to
	// equal the pinned digest.
	ImageRef string
	// ResolveImage resolves an image reference to its local immutable
	// digest. Nil uses DockerImageDigest.
	ResolveImage func(ctx context.Context, ref string) (string, error)
	// SkipImageCheck skips the local image digest comparison entirely.
	SkipImageCheck bool
	// AllowUnpinned permits replaying an archive that recorded no worker
	// image digest. Off by default: unpinned archives cannot prove the
	// environment matches.
	AllowUnpinned bool
	// RequireCommit fails when the archive's binary commit is absent or
	// differs from the running binary's VCS revision.
	RequireCommit bool
	// ExpectManifestSHA256, when set, pins the archive externally: the
	// manifest bytes must hash to this exact digest.
	ExpectManifestSHA256 string
}

// ReplayResult is the outcome of a successful (or first-mismatch) replay.
type ReplayResult struct {
	TaskID            string `json:"task_id"`
	ManifestSHA256    string `json:"manifest_sha256"`
	ReplayDigest      string `json:"replay_digest"`
	ArchiveVerified   bool   `json:"archive_verified"`
	ReplayMatched     bool   `json:"replay_matched"`
	Tables            int    `json:"tables"`
	Exchanges         int    `json:"exchanges"`
	Traces            int    `json:"traces"`
	Blobs             int    `json:"blobs"`
	Pin               Pin    `json:"pin"`
	ImagePinned       bool   `json:"image_pinned"`
	ImageMatch        *bool  `json:"image_match,omitempty"`
	ImageRef          string `json:"image_ref,omitempty"`
	ImageDigest       string `json:"image_digest,omitempty"`
	ImageCheckSkipped bool   `json:"image_check_skipped,omitempty"`
	BinaryCommit      string `json:"binary_commit,omitempty"`
	CommitMatch       *bool  `json:"commit_match,omitempty"`
	UnpinnedAllowed   bool   `json:"unpinned_allowed,omitempty"`
}

// ReplayFile verifies and deterministically replays one archive file.
func ReplayFile(ctx context.Context, path string, opts ReplayOptions) (*ReplayResult, error) {
	info, err := os.Stat(path)
	if err != nil {
		return nil, err
	}
	if info.Size() > maxImportBytes {
		return nil, fmt.Errorf("archive: exceeds the %d-byte import cap", maxImportBytes)
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	return ReplayBytes(ctx, data, opts)
}

// ReplayBytes verifies and deterministically replays one in-memory archive.
func ReplayBytes(ctx context.Context, data []byte, opts ReplayOptions) (*ReplayResult, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	if int64(len(data)) > maxImportBytes {
		return nil, fmt.Errorf("archive: exceeds the %d-byte import cap", maxImportBytes)
	}
	v, err := openArchive(data)
	if err != nil {
		return nil, err
	}
	res := &ReplayResult{
		TaskID:          v.mf.TaskID,
		ManifestSHA256:  v.manifestSHA,
		ArchiveVerified: true,
		Pin:             v.mf.Pin,
	}
	if opts.ExpectManifestSHA256 != "" && !digestEqual(opts.ExpectManifestSHA256, v.manifestSHA) {
		return res, fmt.Errorf("archive: manifest digest mismatch: expected %s, got %s", normalizeDigest(opts.ExpectManifestSHA256), v.manifestSHA)
	}

	rawReplay, ok := v.files["replay.json"]
	if !ok {
		return res, fmt.Errorf("archive: no replay.json in the archive (exported by an older binary? re-export to enable deterministic replay)")
	}
	raw, err := readZipLimited(rawReplay, maxEntryBytes)
	if err != nil {
		return res, err
	}
	var stored replayDoc
	if err := json.Unmarshal(raw, &stored); err != nil {
		return res, fmt.Errorf("archive: parse replay.json: %w", err)
	}
	if stored.Version != replayDocVersion {
		return res, fmt.Errorf("archive: replay.json version %d unsupported (want %d)", stored.Version, replayDocVersion)
	}
	if stored.TaskID != v.mf.TaskID {
		return res, fmt.Errorf("archive: replay.json task %s does not match manifest task %s", stored.TaskID, v.mf.TaskID)
	}
	if stored.Pin != v.mf.Pin {
		return res, fmt.Errorf("archive: replay.json environment pin does not match manifest pin")
	}
	if got := replayDocDigest(stored); got != stored.Digest {
		return res, fmt.Errorf("archive: replay.json digest mismatch: recorded %s, recomputed %s", stored.Digest, got)
	}

	// Re-derive the replay document from the raw archived rows and blobs.
	tableLines := map[string][]string{}
	blobSHA := map[string]string{}
	names := make([]string, 0, len(v.mf.Entries))
	for name := range v.mf.Entries {
		names = append(names, name)
	}
	sort.Strings(names)
	for _, name := range names {
		switch {
		case strings.HasPrefix(name, "tables/") && strings.HasSuffix(name, ".jsonl"):
			table := strings.TrimSuffix(strings.TrimPrefix(name, "tables/"), ".jsonl")
			body, err := v.read(name)
			if err != nil {
				return res, err
			}
			lines, err := canonicalTableLines(body)
			if err != nil {
				return res, fmt.Errorf("archive: canonicalize %s: %w", name, err)
			}
			if want := v.mf.Tables[table]; want != len(lines) {
				return res, fmt.Errorf("archive: manifest says table %s has %d row(s), archive holds %d", table, want, len(lines))
			}
			tableLines[table] = lines
		case strings.HasPrefix(name, "blobs/"):
			key := strings.TrimPrefix(name, "blobs/")
			body, err := v.read(name)
			if err != nil {
				return res, err
			}
			blobSHA[key] = hashBytes(body)
		}
	}
	// Every non-empty manifest table must have an entry.
	for table, count := range v.mf.Tables {
		if count > 0 {
			if _, ok := tableLines[table]; !ok {
				return res, fmt.Errorf("archive: manifest lists %d row(s) for table %s but has no table entry", count, table)
			}
		}
	}
	recomputed, err := makeReplayDoc(v.mf.TaskID, v.mf.Pin, tableLines, blobSHA)
	if err != nil {
		return res, err
	}
	res.Tables = len(recomputed.Tables)
	res.Exchanges = len(recomputed.Exchanges)
	res.Traces = len(recomputed.Traces)
	res.Blobs = len(blobSHA)
	res.ReplayDigest = recomputed.Digest
	if diffs := diffReplayDocs(stored, recomputed); len(diffs) > 0 {
		return res, fmt.Errorf("archive: deterministic replay mismatch (%d difference(s)): %s", len(diffs), strings.Join(diffs, "; "))
	}
	res.ReplayMatched = true

	// Environment pin: the worker image digest must still resolve to the
	// same immutable local image.
	pin := v.mf.Pin
	res.ImagePinned = pin.WorkerImageDigest != ""
	if !res.ImagePinned {
		if !opts.AllowUnpinned {
			return res, fmt.Errorf("archive: worker image was not pinned at export (no image digest); pass --allow-unpinned to replay anyway")
		}
		res.UnpinnedAllowed = true
		res.ImageCheckSkipped = true
	} else if opts.SkipImageCheck {
		res.ImageCheckSkipped = true
	} else {
		ref := strings.TrimSpace(opts.ImageRef)
		if ref == "" {
			ref = pin.WorkerImage
		}
		if ref == "" {
			return res, fmt.Errorf("archive: pinned image digest %s recorded without an image reference", pin.WorkerImageDigest)
		}
		resolver := opts.ResolveImage
		if resolver == nil {
			resolver = DockerImageDigest
		}
		digest, err := resolver(ctx, ref)
		if err != nil {
			return res, err
		}
		res.ImageRef = ref
		res.ImageDigest = digest
		match := digestEqual(digest, pin.WorkerImageDigest)
		res.ImageMatch = &match
		if !match {
			return res, fmt.Errorf("archive: worker image digest mismatch: archive pinned %s, local %s resolves to %s", pin.WorkerImageDigest, ref, digest)
		}
	}

	// Binary build identity: recorded always, enforced on request.
	cur := BinaryPin()
	res.BinaryCommit = cur.Commit
	if pin.Commit != "" && cur.Commit != "" {
		match := pin.Commit == cur.Commit && !cur.CommitModified
		res.CommitMatch = &match
	}
	if opts.RequireCommit {
		if pin.Commit == "" {
			return res, fmt.Errorf("archive: no binary commit recorded; cannot enforce --require-commit")
		}
		if cur.Commit == "" {
			return res, fmt.Errorf("archive: running binary carries no VCS commit; cannot match archived commit %s", pin.Commit)
		}
		if cur.Commit != pin.Commit {
			return res, fmt.Errorf("archive: binary commit mismatch: archive %s, running %s", pin.Commit, cur.Commit)
		}
		if cur.CommitModified {
			return res, fmt.Errorf("archive: running binary was built from a modified worktree; archive commit %s cannot be reproduced", pin.Commit)
		}
	}
	return res, nil
}

// diffReplayDocs compares the recorded replay doc against the one
// re-derived from the archive contents and returns short human-readable
// differences (bounded so a large divergence stays readable).
func diffReplayDocs(stored, recomputed replayDoc) []string {
	var diffs []string
	add := func(format string, args ...any) {
		if len(diffs) < 8 {
			diffs = append(diffs, fmt.Sprintf(format, args...))
		}
	}
	if stored.Digest != recomputed.Digest {
		add("digest recorded=%s recomputed=%s", stored.Digest, recomputed.Digest)
	}
	for name, st := range stored.Tables {
		rc, ok := recomputed.Tables[name]
		if !ok {
			add("table %s recorded but absent from archive", name)
		} else if st != rc {
			add("table %s recorded=%s/%d recomputed=%s/%d", name, st.SHA256, st.Rows, rc.SHA256, rc.Rows)
		}
	}
	for name, rc := range recomputed.Tables {
		if _, ok := stored.Tables[name]; !ok {
			add("table %s present in archive but absent from replay.json", name)
			_ = rc
		}
	}
	if len(stored.Traces) != len(recomputed.Traces) {
		add("trace count recorded=%d recomputed=%d", len(stored.Traces), len(recomputed.Traces))
	} else {
		for i := range stored.Traces {
			if stored.Traces[i] != recomputed.Traces[i] {
				add("trace[%d] (%s) differs", i, recomputed.Traces[i].ID)
				break
			}
		}
	}
	if len(stored.Exchanges) != len(recomputed.Exchanges) {
		add("exchange count recorded=%d recomputed=%d", len(stored.Exchanges), len(recomputed.Exchanges))
	} else {
		for i := range stored.Exchanges {
			if stored.Exchanges[i] != recomputed.Exchanges[i] {
				add("exchange[%d] (%s %s) differs", i, recomputed.Exchanges[i].Method, recomputed.Exchanges[i].ID)
				break
			}
		}
	}
	return diffs
}

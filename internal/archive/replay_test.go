package archive

import (
	"archive/zip"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"sort"
	"strings"
	"testing"
)

const testTaskID = "11111111-1111-4111-8111-111111111111"

type testArchive struct {
	tableLines map[string][]string
	blobs      map[string][]byte
	pin        Pin
	replay     replayDoc
}

func sampleArchive(t *testing.T) *testArchive {
	t.Helper()
	raw := map[string][]string{
		"traces": {
			`{"id":"tr1","task_id":"` + testTaskID + `","intent_id":"in1","step":1,"role":"worker-1","kind":"tool","tool":"http_fetch","payload":{"a":1,"b":{"x":"y"}},"created_at":"2026-12-31T12:00:00+00:00"}`,
			`{"id":"tr2","task_id":"` + testTaskID + `","intent_id":"in1","step":2,"role":"planner","kind":"decision","payload":{"kind":"finish"},"created_at":"2026-12-31T12:00:05+00:00"}`,
		},
		"traffic_index": {
			`{"id":"tx1","task_id":"` + testTaskID + `","intent_id":"in1","method":"GET","url":"http://target.test/","status":200,"req_blob":"tx1-req","resp_blob":"tx1-resp","started_at":"2026-12-31T12:00:01+00:00","duration_ms":12}`,
		},
		"intents": {
			`{"id":"in1","task_id":"` + testTaskID + `","objective":"probe root","state":"done"}`,
		},
		"findings": {}, // empty table: no entry
	}
	tableLines := map[string][]string{}
	for name, lines := range raw {
		c, err := canonicalTableLines([]byte(strings.Join(lines, "\n")))
		if err != nil {
			t.Fatalf("canonicalize %s: %v", name, err)
		}
		tableLines[name] = c
	}
	blobs := map[string][]byte{
		"tx1-req":  []byte("GET / HTTP/1.1\r\nHost: target.test\r\n\r\n"),
		"tx1-resp": []byte("HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok"),
	}
	blobSHA := map[string]string{}
	for k, v := range blobs {
		blobSHA[k] = hashBytes(v)
	}
	pin := Pin{
		Version: "(devel)", Commit: "0123456789abcdef", GoVersion: "go1.27.5",
		WorkerImage: "zerqon-worker:dev", WorkerImageDigest: "sha256:abc123",
		Target: "http://target.test",
	}
	doc, err := makeReplayDoc(testTaskID, pin, tableLines, blobSHA)
	if err != nil {
		t.Fatalf("makeReplayDoc: %v", err)
	}
	return &testArchive{tableLines: tableLines, blobs: blobs, pin: pin, replay: doc}
}

// bytes assembles the archive zip. mutateEntries, when non-nil, runs over
// the content entries before the manifest is computed (allows tampering
// rows); mutateManifest, when non-nil, runs over the manifest before it is
// serialized (allows forging hashes / entry names).
func (a *testArchive) bytes(t *testing.T, mutateEntries func(map[string][]byte), mutateManifest func(*manifest)) []byte {
	t.Helper()
	entries := map[string][]byte{}
	for name, lines := range a.tableLines {
		if len(lines) == 0 {
			continue
		}
		entries["tables/"+name+".jsonl"] = []byte(strings.Join(lines, "\n") + "\n")
	}
	for k, v := range a.blobs {
		entries["blobs/"+k] = v
	}
	docJSON, err := json.MarshalIndent(a.replay, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	entries["replay.json"] = docJSON
	if mutateEntries != nil {
		mutateEntries(entries)
	}
	hashes := map[string]string{}
	for name, data := range entries {
		hashes[name] = hashBytes(data)
	}
	counts := map[string]int{}
	for name, lines := range a.tableLines {
		counts[name] = len(lines)
	}
	mf := manifest{
		Version: archiveFormatVersion, TaskID: testTaskID, Pin: a.pin,
		Tables: counts, Entries: hashes,
	}
	if mutateManifest != nil {
		mutateManifest(&mf)
	}
	mfBytes, err := json.MarshalIndent(mf, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	return zipBytes(t, entries, mfBytes)
}

func zipBytes(t *testing.T, entries map[string][]byte, mfBytes []byte) []byte {
	t.Helper()
	var buf bytes.Buffer
	zw := zip.NewWriter(&buf)
	names := make([]string, 0, len(entries))
	for name := range entries {
		names = append(names, name)
	}
	sort.Strings(names)
	for _, name := range names {
		fw, err := zw.Create(name)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := fw.Write(entries[name]); err != nil {
			t.Fatal(err)
		}
	}
	if mfBytes != nil {
		fw, err := zw.Create("manifest.json")
		if err != nil {
			t.Fatal(err)
		}
		if _, err := fw.Write(mfBytes); err != nil {
			t.Fatal(err)
		}
	}
	if err := zw.Close(); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

func TestReplayDeterministicMatch(t *testing.T) {
	a := sampleArchive(t)
	data := a.bytes(t, nil, nil)
	var resolvedRef string
	res, err := ReplayBytes(context.Background(), data, ReplayOptions{
		ResolveImage: func(_ context.Context, ref string) (string, error) {
			resolvedRef = ref
			return "sha256:ABC123", nil // case-insensitive digest compare
		},
	})
	if err != nil {
		t.Fatalf("replay failed: %v", err)
	}
	if resolvedRef != "zerqon-worker:dev" {
		t.Errorf("resolved ref = %q, want pinned worker image", resolvedRef)
	}
	if !res.ArchiveVerified || !res.ReplayMatched {
		t.Errorf("verified=%v matched=%v, want both true", res.ArchiveVerified, res.ReplayMatched)
	}
	if res.Traces != 2 || res.Exchanges != 1 || res.Blobs != 2 || res.Tables != 3 {
		t.Errorf("counts traces=%d exchanges=%d blobs=%d tables=%d, want 2/1/2/3",
			res.Traces, res.Exchanges, res.Blobs, res.Tables)
	}
	if res.ImageMatch == nil || !*res.ImageMatch {
		t.Errorf("image match not recorded true: %+v", res.ImageMatch)
	}
	if res.ManifestSHA256 == "" || res.ReplayDigest == "" {
		t.Errorf("missing digests: %+v", res)
	}
}

func TestReplayDetectsRowTamperUnderValidManifest(t *testing.T) {
	a := sampleArchive(t)
	// Replace a trace payload but keep the old replay.json digest and
	// rewrite manifest hashes so the zip-level manifest check passes.
	data := a.bytes(t, func(entries map[string][]byte) {
		entries["tables/traces.jsonl"] = bytes.ReplaceAll(entries["tables/traces.jsonl"],
			[]byte(`"x":"y"`), []byte(`"x":"TAMPERED"`))
	}, nil)
	_, err := ReplayBytes(context.Background(), data, ReplayOptions{
		ResolveImage: func(context.Context, string) (string, error) { return "sha256:abc123", nil },
	})
	if err == nil || !strings.Contains(err.Error(), "replay mismatch") {
		t.Fatalf("want replay mismatch, got %v", err)
	}
}

func TestReplayDetectsBlobSwapUnderValidManifest(t *testing.T) {
	a := sampleArchive(t)
	data := a.bytes(t, func(entries map[string][]byte) {
		entries["blobs/tx1-resp"] = []byte("HTTP/1.1 500 Internal Server Error\r\n\r\nerr")
	}, nil)
	_, err := ReplayBytes(context.Background(), data, ReplayOptions{
		ResolveImage: func(context.Context, string) (string, error) { return "sha256:abc123", nil },
	})
	if err == nil || !strings.Contains(err.Error(), "replay mismatch") {
		t.Fatalf("want replay mismatch on swapped blob, got %v", err)
	}
}

func TestReplayRejectsTamperedRowWithoutManifestUpdate(t *testing.T) {
	a := sampleArchive(t)
	data := rewriteZipEntry(t, a.bytes(t, nil, nil), "tables/traces.jsonl", func(b []byte) []byte {
		return append(b, ' ')
	})
	_, err := ReplayBytes(context.Background(), data, ReplayOptions{
		ResolveImage: func(context.Context, string) (string, error) { return "sha256:abc123", nil },
	})
	if err == nil || !strings.Contains(err.Error(), "SHA-256") {
		t.Fatalf("want manifest SHA-256 failure, got %v", err)
	}
}

func rewriteZipEntry(t *testing.T, data []byte, name string, fn func([]byte) []byte) []byte {
	t.Helper()
	zr, err := zip.NewReader(bytes.NewReader(data), int64(len(data)))
	if err != nil {
		t.Fatal(err)
	}
	var buf bytes.Buffer
	zw := zip.NewWriter(&buf)
	for _, f := range zr.File {
		rc, err := f.Open()
		if err != nil {
			t.Fatal(err)
		}
		var b bytes.Buffer
		if _, err := b.ReadFrom(rc); err != nil {
			t.Fatal(err)
		}
		_ = rc.Close()
		content := b.Bytes()
		if f.Name == name {
			content = fn(content)
		}
		fw, err := zw.Create(f.Name)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := fw.Write(content); err != nil {
			t.Fatal(err)
		}
	}
	if err := zw.Close(); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

func TestReplayRejectsUnlistedEntry(t *testing.T) {
	a := sampleArchive(t)
	entries := map[string][]byte{}
	data := func() []byte {
		for name, lines := range a.tableLines {
			if len(lines) > 0 {
				entries["tables/"+name+".jsonl"] = []byte(strings.Join(lines, "\n") + "\n")
			}
		}
		for k, v := range a.blobs {
			entries["blobs/"+k] = v
		}
		docJSON, _ := json.MarshalIndent(a.replay, "", "  ")
		entries["replay.json"] = docJSON
		hashes := map[string]string{}
		for name, b := range entries {
			hashes[name] = hashBytes(b)
		}
		counts := map[string]int{}
		for name, lines := range a.tableLines {
			counts[name] = len(lines)
		}
		mf := manifest{Version: archiveFormatVersion, TaskID: testTaskID, Pin: a.pin, Tables: counts, Entries: hashes}
		mfBytes, _ := json.MarshalIndent(mf, "", "  ")
		// Inject an unlisted entry after the manifest was computed.
		entries["blobs/evil"] = []byte("payload")
		return zipBytes(t, entries, mfBytes)
	}()
	_, err := ReplayBytes(context.Background(), data, ReplayOptions{SkipImageCheck: true})
	if err == nil || !strings.Contains(err.Error(), "unlisted entry") {
		t.Fatalf("want unlisted entry refusal, got %v", err)
	}
}

func TestReplayRejectsDuplicateEntry(t *testing.T) {
	a := sampleArchive(t)
	data := a.bytes(t, nil, nil)
	// Rebuild the zip adding a duplicate blobs/tx1-req entry.
	zr, err := zip.NewReader(bytes.NewReader(data), int64(len(data)))
	if err != nil {
		t.Fatal(err)
	}
	var buf bytes.Buffer
	zw := zip.NewWriter(&buf)
	for _, f := range zr.File {
		rc, _ := f.Open()
		var b bytes.Buffer
		_, _ = b.ReadFrom(rc)
		_ = rc.Close()
		fw, _ := zw.Create(f.Name)
		_, _ = fw.Write(b.Bytes())
		if f.Name == "blobs/tx1-req" {
			fw2, _ := zw.Create(f.Name)
			_, _ = fw2.Write([]byte("duplicate"))
		}
	}
	_ = zw.Close()
	_, err = ReplayBytes(context.Background(), buf.Bytes(), ReplayOptions{SkipImageCheck: true})
	if err == nil || !strings.Contains(err.Error(), "duplicate entry") {
		t.Fatalf("want duplicate entry refusal, got %v", err)
	}
}

func TestReplayRejectsManifestWithUnsafeEntryName(t *testing.T) {
	a := sampleArchive(t)
	data := a.bytes(t, func(entries map[string][]byte) {
		entries["tables/evil-1.jsonl"] = []byte("{}\n")
		delete(entries, "tables/intents.jsonl")
	}, func(mf *manifest) {
		// Point the manifest at a name that is not a valid table.
		delete(mf.Entries, "tables/intents.jsonl")
		mf.Entries["tables/evil-1.jsonl"] = hashBytes([]byte("{}\n"))
	})
	_, err := ReplayBytes(context.Background(), data, ReplayOptions{SkipImageCheck: true})
	if err == nil || !strings.Contains(strings.ToLower(err.Error()), "manifest entry") {
		t.Fatalf("want manifest entry refusal, got %v", err)
	}
}

func TestReplayRejectsUnpinnedUnlessAllowed(t *testing.T) {
	a := sampleArchive(t)
	a.pin.WorkerImageDigest = ""
	a.pin.WorkerImage = "zerqon-worker:dev"
	doc, err := makeReplayDoc(testTaskID, a.pin, a.tableLines, map[string]string{
		"tx1-req": hashBytes(a.blobs["tx1-req"]), "tx1-resp": hashBytes(a.blobs["tx1-resp"]),
	})
	if err != nil {
		t.Fatal(err)
	}
	a.replay = doc
	data := a.bytes(t, nil, nil)
	if _, err := ReplayBytes(context.Background(), data, ReplayOptions{}); err == nil || !strings.Contains(err.Error(), "not pinned") {
		t.Fatalf("want unpinned refusal, got %v", err)
	}
	res, err := ReplayBytes(context.Background(), data, ReplayOptions{AllowUnpinned: true})
	if err != nil {
		t.Fatalf("allow-unpinned replay failed: %v", err)
	}
	if !res.UnpinnedAllowed || !res.ImageCheckSkipped {
		t.Errorf("unpinned flags not set: %+v", res)
	}
}

func TestReplayDetectsImageDrift(t *testing.T) {
	a := sampleArchive(t)
	data := a.bytes(t, nil, nil)
	_, err := ReplayBytes(context.Background(), data, ReplayOptions{
		ResolveImage: func(context.Context, string) (string, error) { return "sha256:different", nil },
	})
	if err == nil || !strings.Contains(err.Error(), "image digest mismatch") {
		t.Fatalf("want image digest mismatch, got %v", err)
	}
	if _, err := ReplayBytes(context.Background(), data, ReplayOptions{
		ResolveImage: func(context.Context, string) (string, error) { return "", errors.New("docker down") },
	}); err == nil || !strings.Contains(err.Error(), "docker down") {
		t.Fatalf("want resolver error surfaced, got %v", err)
	}
	res, err := ReplayBytes(context.Background(), data, ReplayOptions{SkipImageCheck: true})
	if err != nil {
		t.Fatalf("skip image check failed: %v", err)
	}
	if !res.ImageCheckSkipped || res.ImageMatch != nil {
		t.Errorf("skip flags wrong: %+v", res)
	}
}

func TestReplayExpectManifestDigest(t *testing.T) {
	a := sampleArchive(t)
	data := a.bytes(t, nil, nil)
	res, err := ReplayBytes(context.Background(), data, ReplayOptions{SkipImageCheck: true})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := ReplayBytes(context.Background(), data, ReplayOptions{
		SkipImageCheck: true, ExpectManifestSHA256: res.ManifestSHA256,
	}); err != nil {
		t.Fatalf("matching expect digest failed: %v", err)
	}
	if _, err := ReplayBytes(context.Background(), data, ReplayOptions{
		SkipImageCheck: true, ExpectManifestSHA256: strings.Repeat("0", 64),
	}); err == nil || !strings.Contains(err.Error(), "manifest digest mismatch") {
		t.Fatalf("want expect digest mismatch, got %v", err)
	}
}

func TestReplayRequireCommit(t *testing.T) {
	a := sampleArchive(t)
	a.pin.Commit = "deadbeef"
	doc, err := makeReplayDoc(testTaskID, a.pin, a.tableLines, map[string]string{
		"tx1-req": hashBytes(a.blobs["tx1-req"]), "tx1-resp": hashBytes(a.blobs["tx1-resp"]),
	})
	if err != nil {
		t.Fatal(err)
	}
	a.replay = doc
	data := a.bytes(t, nil, nil)
	// Running test binary has no VCS commit: --require-commit must fail.
	if _, err := ReplayBytes(context.Background(), data, ReplayOptions{
		SkipImageCheck: true, RequireCommit: true,
	}); err == nil {
		t.Fatal("want require-commit failure against mismatched/missing running commit")
	} else if !strings.Contains(err.Error(), "commit") {
		t.Fatalf("want commit error, got %v", err)
	}
}

func TestOpenArchiveEntryCap(t *testing.T) {
	a := sampleArchive(t)
	a.blobs["tx1-req"] = bytes.Repeat([]byte("A"), 1024)
	blobSHA := map[string]string{
		"tx1-req":  hashBytes(a.blobs["tx1-req"]),
		"tx1-resp": hashBytes(a.blobs["tx1-resp"]),
	}
	doc, err := makeReplayDoc(testTaskID, a.pin, a.tableLines, blobSHA)
	if err != nil {
		t.Fatal(err)
	}
	a.replay = doc
	data := a.bytes(t, nil, nil)
	old := maxEntryBytes
	maxEntryBytes = 256
	t.Cleanup(func() { maxEntryBytes = old })
	_, err = ReplayBytes(context.Background(), data, ReplayOptions{SkipImageCheck: true})
	if err == nil || !strings.Contains(err.Error(), "cap") {
		t.Fatalf("want entry cap refusal, got %v", err)
	}
}

func TestManifestMissingReplayDoc(t *testing.T) {
	a := sampleArchive(t)
	data := a.bytes(t, func(entries map[string][]byte) {
		delete(entries, "replay.json")
	}, func(mf *manifest) {
		delete(mf.Entries, "replay.json")
	})
	_, err := ReplayBytes(context.Background(), data, ReplayOptions{SkipImageCheck: true})
	if err == nil || !strings.Contains(err.Error(), "replay.json") {
		t.Fatalf("want missing replay.json error, got %v", err)
	}
}

func TestNameAndKeyValidation(t *testing.T) {
	if !validTableName("traffic_index") || validTableName("Traffic") || validTableName("a;drop") || validTableName("1abc") {
		t.Error("validTableName accepted/rejected wrong inputs")
	}
	if !validBlobKey("tx1-req") || validBlobKey("../x") || validBlobKey("a/b") || validBlobKey("") {
		t.Error("validBlobKey accepted/rejected wrong inputs")
	}
	if allowedEntryName("tables/../x.jsonl") || allowedEntryName("other.json") || !allowedEntryName("replay.json") {
		t.Error("allowedEntryName accepted/rejected wrong inputs")
	}
}

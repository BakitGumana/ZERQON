package archive

// Small helpers: uuid parse, zip reads, canonical JSON, local destination,
// blob put.

import (
	"archive/zip"
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strings"

	"github.com/google/uuid"
)

func uuidParse(s string) (uuid.UUID, error) { return uuid.Parse(s) }

// Archive size bounds. The compressed input cap bounds disk/RAM; the
// decompressed caps bound zip bombs (a 2 GiB archive of zeroes inflates to
// petabytes otherwise).
var (
	maxImportBytes   int64 = 2 << 30
	maxEntryBytes    int64 = 128 << 20
	maxTotalExpanded int64 = 1 << 30
)

func readJSON(f *zip.File, out any) error {
	data, err := readZip(f)
	if err != nil {
		return err
	}
	return json.Unmarshal(data, out)
}

func readZip(f *zip.File) ([]byte, error) {
	return readZipLimited(f, maxEntryBytes)
}

// readZipLimited reads one zip entry with an explicit decompressed cap.
func readZipLimited(f *zip.File, limit int64) ([]byte, error) {
	if f.UncompressedSize64 > uint64(limit) {
		return nil, fmt.Errorf("archive: entry %s exceeds the %d-byte cap", f.Name, limit)
	}
	rc, err := f.Open()
	if err != nil {
		return nil, err
	}
	defer func() { _ = rc.Close() }()
	data, err := io.ReadAll(io.LimitReader(rc, limit+1))
	if err != nil {
		return nil, err
	}
	if int64(len(data)) > limit {
		return nil, fmt.Errorf("archive: entry %s exceeds the %d-byte cap", f.Name, limit)
	}
	return data, nil
}

// canonicalJSONLine re-serializes one JSON value with sorted object keys
// and preserved number literals. Export writes rows through this function
// and replay re-runs it, so both sides hash the same canonical bytes
// regardless of PostgreSQL's jsonb key ordering.
func canonicalJSONLine(raw []byte) ([]byte, error) {
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	var v any
	if err := dec.Decode(&v); err != nil {
		return nil, err
	}
	return json.Marshal(v)
}

// canonicalTableLines splits a JSONL table dump into canonical, sorted
// lines. Deterministic ordering makes repeated exports of unchanged data
// byte-identical and replay recomputation independent of row order.
func canonicalTableLines(data []byte) ([]string, error) {
	var lines []string
	for _, raw := range strings.Split(string(data), "\n") {
		if strings.TrimSpace(raw) == "" {
			continue
		}
		c, err := canonicalJSONLine([]byte(raw))
		if err != nil {
			return nil, err
		}
		lines = append(lines, string(c))
	}
	sort.Strings(lines)
	return lines, nil
}

// validBlobKey enforces the blob store's flat-key contract. A key that could
// escape the blob directory (separators, parent refs) is refused before it
// reaches the filesystem or a zip entry name.
func validBlobKey(key string) bool {
	if key == "" || len(key) > 200 || key == "." || key == ".." {
		return false
	}
	if strings.ContainsAny(key, `/\:`) {
		return false
	}
	for _, r := range key {
		if !(r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' || r == '.' || r == '-' || r == '_') {
			return false
		}
	}
	return true
}

// validTableName is the lexical half of the SQL identifier check; the
// semantic half is the live information_schema allowlist queried at import.
func validTableName(t string) bool {
	if t == "" || len(t) > 64 || t == "." || t == ".." {
		return false
	}
	for i, r := range t {
		ok := r >= 'a' && r <= 'z' || r == '_' || (i > 0 && r >= '0' && r <= '9')
		if !ok {
			return false
		}
	}
	return true
}

// writeLocal implements LocalDestination.
func writeLocal(dir, name string, r io.Reader) error {
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	dst := filepath.Join(dir, filepath.Base(name))
	tmp := dst + ".tmp"
	f, err := os.OpenFile(tmp, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o600)
	if err != nil {
		return err
	}
	if _, err := io.Copy(f, r); err != nil {
		_ = f.Close()
		_ = os.Remove(tmp)
		return err
	}
	if err := f.Close(); err != nil {
		_ = os.Remove(tmp)
		return err
	}
	return os.Rename(tmp, dst)
}

// putBlob is the blob-restore seam the Archiver calls; the traffic
// BlobStore satisfies it via Put (adapted below to avoid importing traffic
// from archive - the caller wraps it).
type blobPutter interface {
	Put(key string, data []byte) error
}

func (a *Archiver) putBlob(key string, data []byte) error {
	p, ok := a.Blobs.(blobPutter)
	if !ok {
		return errors.New("archive: blob store does not support writes")
	}
	return p.Put(key, data)
}

package archive

// Small helpers: uuid parse, zip reads, local destination, blob put.

import (
	"archive/zip"
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"

	"github.com/google/uuid"
)

func uuidParse(s string) (uuid.UUID, error) { return uuid.Parse(s) }

func readJSON(f *zip.File, out any) error {
	data, err := readZip(f)
	if err != nil {
		return err
	}
	return json.Unmarshal(data, out)
}

func readZip(f *zip.File) ([]byte, error) {
	rc, err := f.Open()
	if err != nil {
		return nil, err
	}
	defer func() { _ = rc.Close() }()
	return io.ReadAll(rc)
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
// from archive — the caller wraps it).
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

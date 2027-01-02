package tools

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestFilesReadMissNamesExistingFiles(t *testing.T) {
	dir := t.TempDir()
	read := func() string {
		_, err := (&Files{}).Run(context.Background(), &Env{TaskDir: dir}, json.RawMessage(`{"op":"read","path":"step-99.txt"}`))
		if err == nil {
			t.Fatal("missing file read succeeded")
		}
		return err.Error()
	}
	if msg := read(); !strings.Contains(msg, "step-99.txt does not exist") || !strings.Contains(msg, "empty") {
		t.Errorf("empty dir: %s", msg)
	}
	for i := range 12 {
		if err := os.WriteFile(filepath.Join(dir, fmt.Sprintf("step-%03d.txt", i)), nil, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	if msg := read(); strings.Count(msg, "step-0") != 10 || !strings.Contains(msg, "and 2 more") {
		t.Errorf("hint = %s", msg)
	}
}

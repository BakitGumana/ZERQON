package archive

// Environment pinning for deterministic replay (P11): an archive records
// the ZERQON build that produced the engagement and the exact local worker
// image digest the campaign's sandbox ran. Replay refuses to claim a match
// when the pinned image digest no longer resolves to the same image.

import (
	"context"
	"crypto/sha256"
	"fmt"
	"os"
	"os/exec"
	"runtime"
	"runtime/debug"
	"strings"
)

// Pin is the archive's environment identity.
type Pin struct {
	Version           string `json:"version,omitempty"`             // main module version ("(devel)" for local builds)
	Commit            string `json:"commit,omitempty"`              // VCS revision stamped into the binary
	CommitModified    bool   `json:"commit_modified,omitempty"`     // true when the worktree had uncommitted edits
	GoVersion         string `json:"go_version,omitempty"`          // runtime/toolchain version
	WorkerImage       string `json:"worker_image,omitempty"`        // worker image ref the campaign used
	WorkerImageDigest string `json:"worker_image_digest,omitempty"` // resolved local image ID (sha256:...)
	Target            string `json:"target,omitempty"`              // engagement target from the task row
}

// BinaryPin reads the build identity stamped into the running binary.
func BinaryPin() Pin {
	p := Pin{GoVersion: runtime.Version()}
	if bi, ok := debug.ReadBuildInfo(); ok && bi != nil {
		if bi.Main.Version != "" {
			p.Version = bi.Main.Version
		}
		for _, s := range bi.Settings {
			switch s.Key {
			case "vcs.revision":
				p.Commit = s.Value
			case "vcs.modified":
				p.CommitModified = s.Value == "true"
			}
		}
	}
	return p
}

// DockerImageDigest resolves a local image ref to its immutable local image
// ID via the docker CLI (`docker image inspect`). The ID is the sha256
// content digest of the image config; any rebuild of the same tag changes
// it, which is exactly the drift replay must catch.
func DockerImageDigest(ctx context.Context, ref string) (string, error) {
	ref = strings.TrimSpace(ref)
	if ref == "" {
		return "", fmt.Errorf("archive: empty image reference")
	}
	bin := strings.TrimSpace(os.Getenv("ZERQON_DOCKER_BIN"))
	if bin == "" {
		bin = "docker"
	}
	out, err := exec.CommandContext(ctx, bin, "image", "inspect", "--format", "{{.Id}}", ref).CombinedOutput()
	if err != nil {
		return "", fmt.Errorf("archive: resolve image digest %s: %v: %s", ref, err, strings.TrimSpace(string(out)))
	}
	id := strings.TrimSpace(string(out))
	if id == "" {
		return "", fmt.Errorf("archive: image %s has an empty digest", ref)
	}
	if !strings.HasPrefix(id, "sha256:") {
		id = "sha256:" + id
	}
	return id, nil
}

// collectPin builds the archive pin, resolving the worker image digest when
// possible. Failures are warnings, never fatal: an archive without Docker
// is still a valid archive, just unpinned (replay refuses it unless the
// operator explicitly allows unpinned replay).
func (a *Archiver) collectPin(ctx context.Context, target string) (Pin, []string) {
	pin := BinaryPin()
	pin.Target = target
	ref := strings.TrimSpace(a.ImageRef)
	if ref == "" {
		ref = strings.TrimSpace(os.Getenv("ZERQON_WORKER_IMAGE"))
	}
	if ref == "" {
		return pin, []string{"no worker image reference for pinning (set ZERQON_WORKER_IMAGE or pass --image)"}
	}
	pin.WorkerImage = ref
	resolver := a.ResolveImage
	if resolver == nil {
		resolver = DockerImageDigest
	}
	digest, err := resolver(ctx, ref)
	if err != nil {
		return pin, []string{"worker image not pinned: " + err.Error()}
	}
	pin.WorkerImageDigest = digest
	return pin, nil
}

// normalizeDigest lowercases and strips an optional "sha256:" prefix from a
// user-supplied digest argument.
func normalizeDigest(s string) string {
	s = strings.ToLower(strings.TrimSpace(s))
	return strings.TrimPrefix(s, "sha256:")
}

func digestEqual(a, b string) bool {
	return normalizeDigest(a) == normalizeDigest(b)
}

func hashString(s string) string {
	h := sha256.Sum256([]byte(s))
	return fmt.Sprintf("%x", h[:])
}

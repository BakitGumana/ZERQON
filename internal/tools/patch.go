package tools

// The patch tool (roadmap phase 5): applies a unified diff to files in the
// task directory, with backups. This is the auto-fix leg — the model reads
// source with `files`, writes a patch, and `patch` applies it deterministically
// (never itself: the model narrating "I fixed it" is not a fix).
//
// Design:
//   - confinement like files: every target path resolves under the task dir;
//   - a .bak backup is written before the first modification of each file;
//   - hunks apply strictly — context must match at the stated position or
//     within a small search window, else the WHOLE patch for that file fails
//     honestly (a silently mis-applied hunk is worse than a refusal);
//   - new files (--- /dev/null) are created; deletions (+ +++) remove.
// RiskWrite: it changes source that the operator will run. Gated behind
// AllowWrites in the exploiter loop, like sqli.

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
)

// Patch applies a unified diff inside the task directory.
type Patch struct{}

func (p *Patch) Name() string { return "patch" }
func (p *Patch) Risk() Risk   { return RiskWrite }

func (p *Patch) Summary() string {
	return "apply a unified diff to files in the task directory (backups written as <file>.bak) — this changes source code"
}

func (p *Patch) Describe() json.RawMessage {
	return json.RawMessage(`{
  "type": "object",
  "properties": {
    "diff":  {"type": "string", "description": "unified diff text (--- a/file, +++ b/file, @@ hunks)"},
    "source":{"type": "string", "description": "read the diff from a file in the task dir instead"}
  }
}`)
}

type patchArgs struct {
	Diff   string `json:"diff,omitempty"`
	Source string `json:"source,omitempty"`
}

func (p *Patch) Run(ctx context.Context, env *Env, raw json.RawMessage) (*Result, error) {
	var a patchArgs
	if err := json.Unmarshal(raw, &a); err != nil {
		return nil, fmt.Errorf("patch: args: %w", err)
	}
	dir, err := requireTaskDir(env)
	if err != nil {
		return nil, fmt.Errorf("patch: %w", err)
	}
	text := a.Diff
	if a.Source != "" {
		src, serr := taskPath(dir, a.Source)
		if serr != nil {
			return nil, fmt.Errorf("patch: source: %w", serr)
		}
		data, err := os.ReadFile(src)
		if err != nil {
			return nil, fmt.Errorf("patch: read source: %w", err)
		}
		text = string(data)
	}
	if strings.TrimSpace(text) == "" {
		return nil, fmt.Errorf("patch: no diff given")
	}

	patches, err := parseUnifiedDiff(text)
	if err != nil {
		return nil, fmt.Errorf("patch: %w", err)
	}
	if len(patches) == 0 {
		return nil, fmt.Errorf("patch: no file sections found in the diff")
	}

	var out strings.Builder
	applied := 0
	for _, fp := range patches {
		res := applyFilePatch(dir, fp)
		out.WriteString(res.line)
		if res.ok {
			applied++
		}
	}
	if applied == 0 {
		return nil, fmt.Errorf("patch: no file applied:\n%s", out.String())
	}
	return &Result{
		Summary: fmt.Sprintf("%d/%d file(s) patched", applied, len(patches)),
		Output:  []byte(out.String()),
	}, nil
}

// taskPath resolves a task-dir-relative path with the same confinement rule
// as files.
func taskPath(dir, rel string) (string, error) {
	root, err := filepath.Abs(dir)
	if err != nil {
		return "", err
	}
	target := filepath.Clean(filepath.Join(root, rel))
	if !strings.HasPrefix(target, root+string(filepath.Separator)) && target != root {
		return "", fmt.Errorf("path %q escapes the task directory", rel)
	}
	return target, nil
}

// ---- unified diff parsing ----------------------------------------------------

type hunk struct {
	oldStart, oldCount int
	lines              []string // ' ' context, '-' old, '+' new
}

type filePatch struct {
	oldPath, newPath string
	hunks            []hunk
}

// parseUnifiedDiff extracts per-file patch sections. Unknown header lines
// (diff --git, index, mode...) are skipped; anything that looks like hunk
// content outside a section is an error.
func parseUnifiedDiff(text string) ([]filePatch, error) {
	var out []filePatch
	var cur *filePatch
	var h *hunk
	lines := strings.Split(strings.ReplaceAll(text, "\r\n", "\n"), "\n")
	for i, line := range lines {
		if i == len(lines)-1 && line == "" {
			break // trailing newline artifact, not hunk content
		}
		switch {
		case strings.HasPrefix(line, "--- "):
			out = append(out, filePatch{oldPath: strings.TrimSpace(strings.TrimPrefix(line, "--- "))})
			cur = &out[len(out)-1]
			h = nil
		case strings.HasPrefix(line, "+++ "):
			if cur == nil {
				return nil, fmt.Errorf("+++ before ---")
			}
			cur.newPath = strings.TrimSpace(strings.TrimPrefix(line, "+++ "))
		case strings.HasPrefix(line, "@@"):
			if cur == nil {
				return nil, fmt.Errorf("hunk before a file header")
			}
			hh, err := parseHunkHeader(line)
			if err != nil {
				return nil, err
			}
			h = &hh
			cur.hunks = append(cur.hunks, hh)
		case strings.HasPrefix(line, "diff --git"), strings.HasPrefix(line, "index "),
			strings.HasPrefix(line, "new file mode"), strings.HasPrefix(line, "deleted file mode"),
			strings.HasPrefix(line, "old mode"), strings.HasPrefix(line, "new mode"),
			strings.HasPrefix(line, "similarity "), strings.HasPrefix(line, "rename "):
			// header noise between sections
		default:
			if h == nil {
				if strings.TrimSpace(line) == "" {
					continue
				}
				return nil, fmt.Errorf("stray line outside a hunk: %q", truncateStr(line, 60))
			}
			if strings.HasPrefix(line, "\\") {
				continue // "\ No newline at end of file"
			}
			if line == "" {
				// an empty context line may have lost its trailing space
				line = " "
			}
			if !strings.HasPrefix(line, " ") && !strings.HasPrefix(line, "-") && !strings.HasPrefix(line, "+") {
				h = nil // end of the section (next file follows without --- / diff --git)
				continue
			}
			cur.hunks[len(cur.hunks)-1].lines = append(cur.hunks[len(cur.hunks)-1].lines, line)
			_ = h
		}
	}
	return out, nil
}

// parseHunkHeader parses "@@ -l,c +l,c @@ optional".
func parseHunkHeader(line string) (hunk, error) {
	var hn hunk
	body := line
	if len(body) > 2 {
		if i := strings.Index(body[2:], "@@"); i >= 0 {
			body = body[:2+i]
		}
	}
	fields := strings.Fields(strings.TrimPrefix(body, "@@"))
	if len(fields) < 2 {
		return hn, fmt.Errorf("bad hunk header %q", truncateStr(line, 40))
	}
	parseCounts := func(s string) (int, int, error) {
		s = strings.TrimPrefix(s, "-")
		s = strings.TrimPrefix(s, "+")
		if s == "" {
			return 1, 0, nil // "@@ -1 +1 @@" means count 1
		}
		a, b, ok := strings.Cut(s, ",")
		var start, count int
		if _, err := fmt.Sscanf(a, "%d", &start); err != nil {
			return 0, 0, err
		}
		if ok {
			if _, err := fmt.Sscanf(b, "%d", &count); err != nil {
				return 0, 0, err
			}
		} else {
			count = 1
		}
		return start, count, nil
	}
	os, oc, err := parseCounts(fields[0])
	if err != nil {
		return hn, fmt.Errorf("bad hunk header %q", truncateStr(line, 40))
	}
	ns, nc, err := parseCounts(fields[1])
	if err != nil {
		return hn, fmt.Errorf("bad hunk header %q", truncateStr(line, 40))
	}
	hn.oldStart, hn.oldCount = os, oc
	_ = ns
	_ = nc
	return hn, nil
}

func truncateStr(s string, n int) string {
	if len(s) <= n {
		return s
	}
	return s[:n] + "…"
}

// ---- application ---------------------------------------------------------------

type fileResult struct {
	ok   bool
	line string
}

// applyFilePatch applies one file's hunks with backup, honoring
// creation (+ /dev/null) and deletion.
func applyFilePatch(dir string, fp filePatch) fileResult {
	oldPath := strings.TrimPrefix(fp.oldPath, "a/")
	newPath := strings.TrimPrefix(fp.newPath, "b/")
	if newPath == "/dev/null" {
		newPath = oldPath // deletion
	}
	if oldPath == "/dev/null" {
		oldPath = "" // creation
	}
	target := newPath
	if target == "" {
		return fileResult{line: fmt.Sprintf("FAIL %s: no target path", newPath)}
	}
	abs, err := taskPath(dir, target)
	if err != nil {
		return fileResult{line: fmt.Sprintf("FAIL %s: %v", target, err)}
	}

	var original []string
	exists := oldPath != ""
	if exists {
		data, err := os.ReadFile(taskPathMust(dir, oldPath))
		if err != nil {
			return fileResult{line: fmt.Sprintf("FAIL %s: %v", oldPath, err)}
		}
		original = splitLines(string(data))
	} else {
		original = []string{}
	}

	patched, err := applyHunks(original, fp.hunks)
	if err != nil {
		return fileResult{line: fmt.Sprintf("FAIL %s: %v", target, err)}
	}

	// Backup before first write.
	if exists {
		src, _ := taskPath(dir, oldPath)
		_ = os.WriteFile(src+".bak", []byte(strings.Join(original, "\n")), 0o600)
	}
	if err := os.MkdirAll(filepath.Dir(abs), 0o700); err != nil {
		return fileResult{line: fmt.Sprintf("FAIL %s: %v", target, err)}
	}
	if newPath == oldPath && fpIsDeletion(fp) {
		if err := os.Remove(abs); err != nil && !os.IsNotExist(err) {
			return fileResult{line: fmt.Sprintf("FAIL %s: %v", target, err)}
		}
		return fileResult{ok: true, line: fmt.Sprintf("DELETED %s (backup .bak)", target)}
	}
	if err := os.WriteFile(abs, []byte(strings.Join(patched, "\n")), 0o600); err != nil {
		return fileResult{line: fmt.Sprintf("FAIL %s: %v", target, err)}
	}
	verb := "PATCHED"
	if !exists {
		verb = "CREATED"
	}
	return fileResult{ok: true, line: fmt.Sprintf("%s %s (%d hunks, backup .bak)", verb, target, len(fp.hunks))}
}

func taskPathMust(dir, rel string) string {
	p, err := taskPath(dir, rel)
	if err != nil {
		return rel
	}
	return p
}

func fpIsDeletion(fp filePatch) bool {
	return fp.newPath == "/dev/null"
}

// applyHunks applies hunks in order, searching near the stated position
// when the file has drifted, and refusing on real mismatches.
func applyHunks(content []string, hunks []hunk) ([]string, error) {
	cur := 0 // line index in the ORIGINAL content consumed so far
	for hi, h := range hunks {
		expected := hunkOldLines(h)
		if len(expected) == 0 {
			// Pure-addition hunk (new file, or an insertion with no
			// context): place at the stated position. Insertion hunks
			// without context are ambiguous by nature — the patch tool
			// documents that context lines make placement reliable.
			at := h.oldStart
			if at < cur {
				at = cur
			}
			if at > len(content) {
				at = len(content)
			}
			newLines := hunkNewLines(h)
			replacement := append(append([]string{}, content[:at]...), newLines...)
			replacement = append(replacement, content[at:]...)
			content = replacement
			cur = at + len(newLines)
			continue
		}
		want := h.oldStart - 1
		if want < 0 {
			want = 0
		}
		pos := -1
		if matchAt(content, want, expected) {
			pos = want
		} else {
			// drift search: near the stated position first
			for d := 1; d <= 50 && pos < 0; d++ {
				if matchAt(content, want+d, expected) {
					pos = want + d
				} else if want-d >= cur && matchAt(content, want-d, expected) {
					pos = want - d
				}
			}
		}
		if pos < 0 || pos < cur {
			return nil, fmt.Errorf("hunk %d does not match the file at line %d", hi+1, h.oldStart)
		}
		newLines := hunkNewLines(h)
		replacement := append(append([]string{}, content[:pos]...), newLines...)
		replacement = append(replacement, content[pos+len(expected):]...)
		content = replacement
		cur = pos + len(expected)
	}
	return content, nil
}

// stripMarker drops the leading diff marker character (' ', '-', '+').
func stripMarker(l string) string {
	if len(l) == 0 {
		return ""
	}
	return l[1:]
}

// hunkOldLines: context + '-' lines (what the file should contain now).
// Every line's FIRST character is the diff marker — strip it for both
// markers (' ' for context, '-' for removals) or context never matches.
func hunkOldLines(h hunk) []string {
	var out []string
	for _, l := range h.lines {
		if strings.HasPrefix(l, "+") {
			continue
		}
		out = append(out, stripMarker(l))
	}
	return out
}

// hunkNewLines: context + '+' lines (what the file becomes).
func hunkNewLines(h hunk) []string {
	var out []string
	for _, l := range h.lines {
		if strings.HasPrefix(l, "-") {
			continue
		}
		out = append(out, stripMarker(l))
	}
	return out
}

// matchAt compares expected lines at position i (exact).
func matchAt(content []string, i int, expected []string) bool {
	if i < 0 || i+len(expected) > len(content) {
		return false
	}
	for j, want := range expected {
		if content[i+j] != want {
			return false
		}
	}
	return true
}

// splitLines keeps every line (no trailing-newline normalization loss:
// a file that ended without \n round-trips because Join re-adds only
// between lines — the last line stays as-is).
func splitLines(s string) []string {
	if s == "" {
		return []string{}
	}
	lines := strings.Split(strings.ReplaceAll(s, "\r\n", "\n"), "\n")
	return lines
}

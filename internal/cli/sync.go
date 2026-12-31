package cli

// zerqon sync (P8): the engagement as a git repo - evidence, findings,
// graph, scope and notes as files under version control, committed with
// the operator's identity. Reviewable in a PR, diffable, no vendor: scope
// drift and engagement diff fall out for free (what changed since last
// month - new hosts, new endpoints, moved severities).

import (
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"

	"github.com/spf13/cobra"

	"github.com/BakitGumana/zerqon/internal/redact"
)

var syncOpts struct {
	dir          string
	message      string
	allowSecrets bool
}

var syncCmd = &cobra.Command{
	Use:   "sync",
	Short: "Commit the engagement directory to its git repo (P8: reviewable, diffable, no vendor)",
	RunE:  runSync,
}

func init() {
	syncCmd.Flags().StringVar(&syncOpts.dir, "dir", "zerqon-runs", "the engagement directory (git repo root)")
	syncCmd.Flags().StringVar(&syncOpts.message, "message", "", "commit message (default: auto-generated from the changed files)")
	syncCmd.Flags().BoolVar(&syncOpts.allowSecrets, "allow-secrets", false, "commit even when changed files contain credential-shaped strings")
	rootCmd.AddCommand(syncCmd)
}

func runSync(cmd *cobra.Command, args []string) error {
	dir := syncOpts.dir
	if _, err := os.Stat(filepath.Join(dir, ".git")); os.IsNotExist(err) {
		// First sync: init the repo and write the engagement .gitignore
		// (traffic blobs and scratch stay out; the reviewable files stay in).
		if out, err := git(dir, "init"); err != nil {
			return fmt.Errorf("sync: git init: %s (%v)", strings.TrimSpace(out), err)
		}
		gitignore := "# ZERQON engagement repo\n" +
			"traffic/_blobs/\n" +
			"*.db\n" +
			"scratch/\n"
		if err := os.WriteFile(filepath.Join(dir, ".gitignore"), []byte(gitignore), 0o644); err != nil {
			return err
		}
		fmt.Printf("sync: initialized engagement repo at %s\n", dir)
	}
	// Git history is permanent and gets pushed: refuse credentials BEFORE
	// anything is staged, so a refusal leaves the index untouched.
	if !syncOpts.allowSecrets {
		found, err := scanSyncSecrets(dir)
		if err != nil {
			return fmt.Errorf("sync: secret scan: %w", err)
		}
		if len(found) > 0 {
			const show = 20
			for i, f := range found {
				if i == show {
					fmt.Printf("  ... and %d more\n", len(found)-show)
					break
				}
				fmt.Printf("  ! %s\n", f)
			}
			return fmt.Errorf("sync: refused, %d possible secret(s) in changed files - remove them, add the files to .gitignore, or pass --allow-secrets", len(found))
		}
	}
	// Stage everything (the .gitignore bounds it) and report the drift.
	if out, err := git(dir, "add", "-A"); err != nil {
		return fmt.Errorf("sync: git add: %s (%v)", strings.TrimSpace(out), err)
	}
	drift, err := git(dir, "status", "--porcelain")
	if err != nil {
		return err
	}
	if strings.TrimSpace(drift) == "" {
		fmt.Println("sync: nothing changed since the last commit - no drift")
		return nil
	}
	// Drift summary: the engagement-diff view (new/modified/deleted).
	added, modified, removed := 0, 0, 0
	for _, line := range strings.Split(strings.TrimSpace(drift), "\n") {
		switch {
		case strings.HasPrefix(line, "A "), strings.HasPrefix(line, "??"):
			added++
		case strings.HasPrefix(line, "M "), strings.HasPrefix(line, " D"):
			modified++
		case strings.HasPrefix(line, "D "):
			removed++
		}
	}
	msg := syncOpts.message
	if msg == "" {
		msg = fmt.Sprintf("engagement sync: %d added, %d modified, %d removed", added, modified, removed)
	}
	if out, err := git(dir, "commit", "-m", msg, "--allow-empty"); err != nil {
		return fmt.Errorf("sync: git commit: %s (%v)", strings.TrimSpace(out), err)
	}
	fmt.Printf("sync: committed (%d added, %d modified, %d removed)\n", added, modified, removed)
	fmt.Printf("  review with: git -C %s log --stat\n", dir)
	return nil
}

// maxSyncScanBytes bounds one scanned file. A larger file is reported as
// unscanned instead of being committed unchecked.
const maxSyncScanBytes = 64 << 20

// scanSyncSecrets checks every file the next commit would add or change and
// returns one printable line per problem (never the secret itself).
func scanSyncSecrets(dir string) ([]string, error) {
	seen := map[string]bool{}
	var found []string
	for _, args := range [][]string{
		{"ls-files", "-z", "--others", "--modified", "--exclude-standard"},
		{"diff", "--cached", "--name-only", "--no-renames", "--relative", "-z"},
	} {
		out, err := gitCmd(dir, args...).Output() // stdout only: warnings are not paths
		if err != nil {
			return nil, fmt.Errorf("git %s: %w", args[0], err)
		}
		for _, name := range strings.Split(string(out), "\x00") {
			if name == "" || seen[name] {
				continue
			}
			seen[name] = true
			path := filepath.Join(dir, filepath.FromSlash(name))
			info, err := os.Lstat(path)
			if os.IsNotExist(err) {
				continue // deleted: nothing to leak
			}
			if err != nil {
				return nil, err
			}
			if !info.Mode().IsRegular() {
				continue // git stores a symlink's target path, not its content
			}
			if info.Size() > maxSyncScanBytes {
				found = append(found, fmt.Sprintf("%q: too large to scan (%d MB)", name, info.Size()>>20))
				continue
			}
			b, err := os.ReadFile(path)
			if err != nil {
				return nil, err
			}
			for _, h := range redact.Secrets(string(b)) {
				found = append(found, fmt.Sprintf("%q line %d: %s", name, h.Line, h.Rule))
			}
		}
	}
	return found, nil
}

// gitCmd builds one git command in dir. Hooks and fsmonitor are disabled:
// the engagement directory holds tool- and target-derived content, and a
// sync must never execute anything from it.
func gitCmd(dir string, args ...string) *exec.Cmd {
	full := append([]string{"-C", dir, "-c", "core.hooksPath=/dev/null", "-c", "core.fsmonitor=false"}, args...)
	c := exec.Command("git", full...)
	c.Env = append(os.Environ(), "GIT_AUTHOR_DATE="+time.Now().Format(time.RFC3339))
	return c
}

// git runs one git command in dir and returns its combined output.
func git(dir string, args ...string) (string, error) {
	out, err := gitCmd(dir, args...).CombinedOutput()
	return string(out), err
}

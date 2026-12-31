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
)

var syncOpts struct {
	dir     string
	message string
}

var syncCmd = &cobra.Command{
	Use:   "sync",
	Short: "Commit the engagement directory to its git repo (P8: reviewable, diffable, no vendor)",
	RunE:  runSync,
}

func init() {
	syncCmd.Flags().StringVar(&syncOpts.dir, "dir", "zerqon-runs", "the engagement directory (git repo root)")
	syncCmd.Flags().StringVar(&syncOpts.message, "message", "", "commit message (default: auto-generated from the changed files)")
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

// git runs one git command in dir and returns its combined output.
func git(dir string, args ...string) (string, error) {
	full := append([]string{"-C", dir}, args...)
	c := exec.Command("git", full...)
	c.Env = append(os.Environ(), "GIT_AUTHOR_DATE="+time.Now().Format(time.RFC3339))
	out, err := c.CombinedOutput()
	return string(out), err
}

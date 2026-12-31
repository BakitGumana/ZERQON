package cli

// zerqon scope (P5): sign, verify, and check the engagement scope file.
// The signed artifact is what a campaign consumes: a failed verification
// refuses the run, and outside the time window the campaign WAITS.

import (
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"strings"
	"time"

	"github.com/spf13/cobra"

	"github.com/BakitGumana/zerqon/internal/auth"
	"github.com/BakitGumana/zerqon/internal/scopefile"
)

var scopeOpts struct {
	file    string
	out     string
	keyDir  string
	require bool
}

var scopeCmd = &cobra.Command{
	Use:   "scope",
	Short: "Sign, verify, and check the engagement scope file (P5)",
}

var scopeSignCmd = &cobra.Command{
	Use:   "sign",
	Short: "Sign a scope file with the operator's local key",
	RunE: func(cmd *cobra.Command, args []string) error {
		s, err := scopefile.Load(scopeOpts.file)
		if err != nil {
			return err
		}
		key, err := scopeKey()
		if err != nil {
			return err
		}
		s.Sign(key)
		out := scopeOpts.out
		if out == "" {
			out = scopeOpts.file
		}
		if err := s.Save(out); err != nil {
			return err
		}
		fmt.Printf("scope signed: %s (target %s, %d host(s), signature %s...)\n",
			out, s.Target, len(s.Hosts), s.Signature[:16])
		return nil
	},
}

var scopeVerifyCmd = &cobra.Command{
	Use:   "verify",
	Short: "Verify a scope file's signature and print the effective scope",
	RunE: func(cmd *cobra.Command, args []string) error {
		s, err := scopefile.Load(scopeOpts.file)
		if err != nil {
			return err
		}
		key, err := scopeKey()
		if err != nil {
			return err
		}
		if !s.Verify(key) {
			if s.Signature == "" {
				return fmt.Errorf("scope %s is UNSIGNED - sign it before a campaign consumes it", scopeOpts.file)
			}
			return fmt.Errorf("scope %s FAILED signature verification - it was modified after signing", scopeOpts.file)
		}
		b, _ := json.MarshalIndent(map[string]any{
			"target": s.Target, "hosts": s.Hosts, "deny_patterns": s.DenyRe,
			"allowed_methods": s.Methods, "rate_rpm": s.RateRPM, "window": s.Window,
			"verified": true,
		}, "", "  ")
		fmt.Println(string(b))
		return nil
	},
}

var scopeCheckCmd = &cobra.Command{
	Use:   "check",
	Short: "Check the scope file for a campaign start (signature required when --require is set, window reported)",
	RunE: func(cmd *cobra.Command, args []string) error {
		s, err := scopefile.Load(scopeOpts.file)
		if err != nil {
			return err
		}
		key, err := scopeKey()
		if err != nil {
			return err
		}
		if scopeOpts.require && !s.Verify(key) {
			return fmt.Errorf("scope %s is not validly signed and the campaign requires a signed scope", scopeOpts.file)
		}
		now := time.Now()
		inWindow := s.InWindow(now)
		fmt.Printf("scope: target %s, %d host(s), rate %d rpm\n",
			s.Target, len(s.Hosts), s.RateRPM)
		if s.Window != nil {
			fmt.Printf("window: %s-%s %v — in-window now: %v (outside the window the campaign WAITS)\n",
				s.Window.Start, s.Window.End, s.Window.Days, inWindow)
		} else {
			fmt.Println("window: unrestricted")
		}
		if u := s.Unenforced(); len(u) > 0 {
			fmt.Printf("not enforced: %s (scan --scope-file refuses a scope that sets these)\n", strings.Join(u, ", "))
		}
		if s.Verify(key) {
			fmt.Println("signature: verified")
		} else if s.Signature == "" {
			fmt.Println("signature: UNSIGNED (scan --scope-file refuses this without --allow-unsigned-scope)")
		} else {
			fmt.Println("signature: INVALID — the file was modified after signing")
		}
		return nil
	},
}

// scopeKey derives the scope-signing key from the operator's local key
// material: the same machine that signs is the machine that verifies.
func scopeKey() ([]byte, error) {
	dir := scopeOpts.keyDir
	if dir == "" {
		dir = auth.DefaultKeysDir()
	}
	key, err := auth.LoadOrCreateKey(dir)
	if err != nil {
		return nil, fmt.Errorf("scope: key material: %w", err)
	}
	k := sha256.Sum256(key)
	return k[:], nil
}

func init() {
	for _, sc := range []*cobra.Command{scopeSignCmd, scopeVerifyCmd, scopeCheckCmd} {
		sc.Flags().StringVar(&scopeOpts.file, "file", "scope.json", "the engagement scope file")
		sc.Flags().StringVar(&scopeOpts.keyDir, "key-dir", "", "key directory override (default: the operator's key dir)")
	}
	scopeSignCmd.Flags().StringVar(&scopeOpts.out, "out", "", "signed output path (default: in place)")
	scopeCheckCmd.Flags().BoolVar(&scopeOpts.require, "require-signed", false, "fail when the scope file is not validly signed")
	scopeCmd.AddCommand(scopeSignCmd, scopeVerifyCmd, scopeCheckCmd)
	rootCmd.AddCommand(scopeCmd)
}

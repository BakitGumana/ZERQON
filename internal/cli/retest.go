package cli

// zerqon retest (P1): the retest loop's CLI surface - re-runs a v2
// finding's own captured exchange, applies the honest lifecycle, and
// issues SIGNED RETEST CERTIFICATES: timestamped, chained to the original
// evidence hash, sealed with the operator's local key. "fixed" holds only
// when the original payload no longer fires AND the benign control still
// responds clean - a WAF that blocks everything is cannot_confirm, never
// a fix. PostgreSQL only - the v2 evidence store is where bound proof
// lives.

import (
	"context"
	"crypto/sha256"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/spf13/cobra"

	"github.com/BakitGumana/zerqon/internal/analyst"
	"github.com/BakitGumana/zerqon/internal/auth"
	"github.com/BakitGumana/zerqon/internal/browserauth"
	"github.com/BakitGumana/zerqon/internal/evidence"
	"github.com/BakitGumana/zerqon/internal/llm"
	"github.com/BakitGumana/zerqon/internal/loginagent"
	"github.com/BakitGumana/zerqon/internal/storage"
	"github.com/BakitGumana/zerqon/internal/traffic"
	"github.com/BakitGumana/zerqon/internal/web"
)

var retestOpts struct {
	finding string
	scan    string
	out     string

	insecure bool
}

var retestCmd = &cobra.Command{
	Use:   "retest",
	Short: "Retest findings and issue signed retest certificates (still_reproducible | fixed | cannot_confirm)",
	RunE:  runRetest,
}

func init() {
	retestCmd.Flags().StringVar(&retestOpts.finding, "finding", "", "finding id to retest (or use --scan for all of them)")
	retestCmd.Flags().StringVar(&retestOpts.scan, "scan", "", "retest every finding of this scan/task id")
	retestCmd.Flags().StringVar(&retestOpts.out, "out", "", "write the certificates here (default: zerqon-runs/retest/<scan>-<timestamp>/)")
	retestCmd.Flags().BoolVar(&retestOpts.insecure, "insecure", false, "skip TLS certificate verification (self-signed targets); recorded in the certificate")
	retestCmd.MarkFlagsOneRequired("finding", "scan")
	retestCmd.MarkFlagsMutuallyExclusive("finding", "scan")
	rootCmd.AddCommand(retestCmd)
}

// openSessionStore opens the machine-local sealed session store (same home as
// the console), so a credentialed re-login's fresh session is saved for reuse.
// Returns nil on failure - saving is best-effort.
func openSessionStore() *auth.SessionStore {
	base, err := os.UserConfigDir()
	if err != nil {
		base = "."
	}
	st, err := auth.NewSessionStore(filepath.Join(base, "zerqon", "sessions"), auth.DefaultKeysDir())
	if err != nil {
		return nil
	}
	return st
}

// retestFormAnalyzer builds the login-form analyzer when AI is configured, so
// a credentialed re-login can read an unfamiliar login form. Returns nil when
// AI is off - the driver then needs the stored credential's selectors.
func retestFormAnalyzer(st *storage.Store) browserauth.FormAnalyzer {
	cfg, err := llm.Resolve()
	if err != nil {
		return nil
	}
	a, err := analyst.NewFromConfig(st, cfg)
	if err != nil {
		return nil
	}
	return loginagent.FormAnalyzer(a)
}

func runRetest(cmd *cobra.Command, args []string) error {
	if retestOpts.finding == "" && retestOpts.scan == "" {
		return fmt.Errorf("zerqon retest needs --finding <id> or --scan <id>")
	}
	st, err := openStore()
	if err != nil {
		return err
	}
	defer func() { _ = st.Close() }()

	if !st.IsPostgres() {
		return fmt.Errorf("zerqon retest needs PostgreSQL (ZERQON_DB=postgres) - the v2 evidence store is where bound proof lives")
	}
	db := st.SQL()
	ts := traffic.NewPostgresStore(db, traffic.NewBlobStore(web.DefaultTrafficBlobDir()))
	v := evidence.NewVerifier(evidence.NewPostgresStore(db), ts, nil)

	// The signing key derives from the operator's local key material: the
	// certificate is only verifiable on machines that hold the same key -
	// which is the point (the client verifies against the engagement key).
	localKey, err := auth.LoadOrCreateKey(auth.DefaultKeysDir())
	if err != nil {
		return fmt.Errorf("retest: signing key: %w", err)
	}
	signKey := sha256.Sum256(localKey)

	// Auto re-login: when a retest proves nothing because the captured login
	// expired, mint a fresh session from the operator's stored credentials and
	// measure again. Best-effort - a missing secrets store or credential just
	// leaves the retest inconclusive, as before.
	if secrets, serr := auth.NewSecretsStore(db, localKey); serr == nil {
		v.SetRelogin(loginagent.Deps{
			Credentials: auth.NewCredentialStore(secrets),
			Sessions:    openSessionStore(),
			Analyzer:    retestFormAnalyzer(st),
		}.Relogin())
	}

	ctx, cancel := context.WithTimeout(context.Background(), 120*time.Second)
	defer cancel()

	ids := []string{retestOpts.finding}
	if retestOpts.scan != "" {
		findings, ferr := v.Store().ListFindings(ctx, retestOpts.scan, 500)
		if ferr != nil {
			return fmt.Errorf("retest: list findings: %w", ferr)
		}
		if len(findings) == 0 {
			return fmt.Errorf("retest: scan %s has no findings", retestOpts.scan)
		}
		ids = ids[:0]
		for _, f := range findings {
			ids = append(ids, f.ID)
		}
	}

	var certs []evidence.RetestCertificate
	for _, id := range ids {
		cert, cerr := evidence.BuildRetestCertificate(v, id, time.Now(), retestOpts.insecure)
		if cerr != nil {
			fmt.Printf("  ! %s: %v\n", id, cerr)
			continue
		}
		cert.Sign(signKey[:])
		certs = append(certs, *cert)
		// Keep the finding's lifecycle coherent with the measured outcome
		// (the certificate measures; the loop's lifecycle rule applies it).
		// Each update gets its own deadline: a long --scan must not leave
		// the later findings without their lifecycle update.
		lctx, lcancel := context.WithTimeout(context.Background(), 30*time.Second)
		if _, lerr := v.ApplyCertificate(lctx, cert); lerr != nil {
			fmt.Printf("  ! lifecycle update for %s: %v\n", id, lerr)
		}
		lcancel()
		fmt.Print(evidence.RenderCertificate(*cert))
		fmt.Println()
	}
	if len(certs) == 0 {
		return fmt.Errorf("retest: no certificates issued")
	}
	out := retestOpts.out
	if out == "" {
		scan := retestOpts.scan
		if scan == "" {
			scan = certs[0].FindingID
		}
		out = filepath.Join("zerqon-runs", "retest", fmt.Sprintf("%s-%d", scan, time.Now().Unix()))
	}
	if err := os.MkdirAll(out, 0o755); err != nil {
		return fmt.Errorf("retest: out dir: %w", err)
	}
	jsonPath := filepath.Join(out, "certificates.json")
	b, err := evidence.MarshalCertificates(certs)
	if err != nil {
		return err
	}
	if err := os.WriteFile(jsonPath, b, 0o644); err != nil {
		return err
	}
	var md strings.Builder
	md.WriteString("# Retest certificates\n\n")
	for _, c := range certs {
		md.WriteString(evidence.RenderCertificate(c))
		md.WriteString("\n")
	}
	mdPath := filepath.Join(out, "certificates.md")
	if err := os.WriteFile(mdPath, []byte(md.String()), 0o644); err != nil {
		return err
	}
	fmt.Printf("issued %d certificate(s):\n  %s\n  %s\n", len(certs), jsonPath, mdPath)
	return nil
}

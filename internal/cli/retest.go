package cli

// zerqon retest (B4): the retest loop's CLI surface. Re-runs a v2 finding's
// own captured exchange and applies the honest lifecycle. PostgreSQL only —
// the v2 evidence store is where bound proof lives.

import (
	"context"
	"fmt"
	"time"

	"github.com/spf13/cobra"

	"github.com/IloveSinigang666/zerqon/internal/evidence"
	"github.com/IloveSinigang666/zerqon/internal/traffic"
	"github.com/IloveSinigang666/zerqon/internal/web"
)

var retestOpts struct {
	finding string
}

var retestCmd = &cobra.Command{
	Use:   "retest",
	Short: "Re-run a finding's captured exchange and update its status (still_reproducible | fixed | cannot_confirm)",
	RunE:  runRetest,
}

func init() {
	retestCmd.Flags().StringVar(&retestOpts.finding, "finding", "", "finding id to retest (required)")
	_ = retestCmd.MarkFlagRequired("finding")
	rootCmd.AddCommand(retestCmd)
}

func runRetest(cmd *cobra.Command, args []string) error {
	st, err := openStore()
	if err != nil {
		return err
	}
	defer func() { _ = st.Close() }()

	if !st.IsPostgres() {
		return fmt.Errorf("zerqon retest needs PostgreSQL (ZERQON_DB=postgres) — the v2 evidence store is where bound proof lives")
	}
	db := st.SQL()
	ts := traffic.NewPostgresStore(db, traffic.NewBlobStore(web.DefaultTrafficBlobDir()))
	v := evidence.NewVerifier(evidence.NewPostgresStore(db), ts, nil)

	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()

	outcome, err := v.Retest(ctx, retestOpts.finding, v.ReplayCheck(retestOpts.finding))
	if err != nil {
		return err
	}

	f, ferr := v.Store().GetFinding(ctx, retestOpts.finding)
	fmt.Printf("retest outcome: %s\n", outcome)
	switch outcome {
	case evidence.RetestStillReproducible:
		fmt.Println("the bound quote still appears in the fresh response — the finding reproduces")
	case evidence.RetestFixed:
		fmt.Println("the exchange no longer reproduces the quote — finding closed as fixed (original evidence preserved)")
	case evidence.RetestCannotConfirm:
		fmt.Println("could not confirm — the replay failed or the quote did not reappear")
		fmt.Println("NOTE: cannot_confirm is NOT proof of a fix (denied target, missing dependency and transient errors look the same)")
	}
	if ferr == nil && f != nil {
		fmt.Printf("finding: %s [%s/%s] status=%s\n", f.Title, f.Severity, f.Verdict, f.Status)
	}
	return nil
}

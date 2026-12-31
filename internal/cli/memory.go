package cli

import (
	"fmt"
	"strings"

	"github.com/spf13/cobra"

	"github.com/BakitGumana/zerqon/internal/campaign"
	"github.com/BakitGumana/zerqon/internal/memory"
	"github.com/BakitGumana/zerqon/internal/redact"
)

var memoryOpts struct{ kind, subject, detail, outcome string }

var memoryCmd = &cobra.Command{
	Use:   "memory",
	Short: "Engagement memory: what worked on a host, shown to the next campaign against it",
}

func init() {
	add := &cobra.Command{
		Use: "add", Short: "Record a note", Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, args []string) error {
			if len(redact.Secrets(memoryOpts.detail)) > 0 {
				return fmt.Errorf("memory: the note looks like it contains a credential - notes are sent to the model, so leave it out")
			}
			p, err := memory.Open(memory.DefaultDir())
			if err != nil {
				return err
			}
			o := memoryOpts
			return p.Record(o.kind, strings.ToLower(strings.TrimSpace(o.subject)), o.detail, o.outcome, "operator")
		},
	}
	add.Flags().StringVar(&memoryOpts.subject, "subject", "", "exact host (briefs campaigns against it) or a technology name (listed only)")
	add.Flags().StringVar(&memoryOpts.detail, "detail", "", "what to remember")
	add.Flags().StringVar(&memoryOpts.kind, "kind", "note", "payload | waf | suppression | auth-pattern | wordlist | note")
	add.Flags().StringVar(&memoryOpts.outcome, "outcome", "noted", "fired | blocked | suppressed | noted")
	_ = add.MarkFlagRequired("subject")
	_ = add.MarkFlagRequired("detail")

	list := &cobra.Command{
		Use: "list [subject]", Short: "Show notes, newest first", Args: cobra.MaximumNArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			p, err := memory.Open(memory.DefaultDir())
			if err != nil {
				return err
			}
			for _, e := range p.Relevant(strings.Join(args, ""), len(p.Entries)) {
				fmt.Printf("%s  %-28s %s\n", e.At.Format("2006-01-02"), e.Subject, campaign.MemoryLine(e))
			}
			return nil
		},
	}
	export := &cobra.Command{
		Use: "export <file>", Short: "Write all notes to a shareable file (names every client host)", Args: cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			p, err := memory.Open(memory.DefaultDir())
			if err != nil {
				return err
			}
			return p.Export(args[0])
		},
	}
	imp := &cobra.Command{
		Use: "import <file>", Short: "Merge an exported file into this profile", Args: cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			other, err := memory.ReadBundle(args[0])
			if err != nil {
				return err
			}
			p, err := memory.Open(memory.DefaultDir())
			if err != nil {
				return err
			}
			n, err := p.Import(other)
			if err != nil {
				return err
			}
			fmt.Printf("memory: %d new note(s)\n", n)
			return nil
		},
	}
	memoryCmd.AddCommand(add, list, export, imp)
	rootCmd.AddCommand(memoryCmd)
}

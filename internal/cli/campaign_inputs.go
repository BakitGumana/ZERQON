package cli

// Flags for what the operator brings to a v2 campaign; internal/campaign
// checks and applies them.

import (
	"fmt"
	"os"
	"time"

	"github.com/spf13/cobra"

	"github.com/BakitGumana/zerqon/internal/campaign"
	"github.com/BakitGumana/zerqon/internal/memory"
)

type campaignInputOpts struct {
	scopeFile     string
	allowUnsigned bool
	window        string
	windowTZ      string
	stopAt        string
	stopSeverity  string
	importFile    string
	noMemory      bool
}

var campaignInputFlags campaignInputOpts

// v2OnlyFlags must never be silently ignored by the v1 scanner: a scope file
// that does not apply is worse than an error.
var v2OnlyFlags = []string{"scope-file", "allow-unsigned-scope", "window", "window-tz", "stop-at", "stop-on-severity", "import", "no-memory"}

func init() {
	f, o := scanCmd.Flags(), &campaignInputFlags
	f.StringVar(&o.scopeFile, "scope-file", "", "v2: signed engagement scope; its hosts become the only reachable hosts (see `zerqon scope sign`)")
	f.BoolVar(&o.allowUnsigned, "allow-unsigned-scope", false, "v2: accept a --scope-file that was never signed (a modified one is always refused)")
	f.StringVar(&o.window, "window", "", `v2: only start work inside this window, e.g. "Mon-Fri 22:00-04:00" (days optional)`)
	f.StringVar(&o.windowTZ, "window-tz", "", "v2: IANA timezone of --window (default: local)")
	f.StringVar(&o.stopAt, "stop-at", "", `v2: end the campaign after a duration ("4h") or at a local time ("2026-01-31 18:00")`)
	f.StringVar(&o.stopSeverity, "stop-on-severity", "", "v2: end the campaign at the first proven finding of this severity or higher (critical|high|medium|low|info)")
	f.StringVar(&o.importFile, "import", "", "v2: curl commands, an OpenAPI/Swagger document or a HAR capture; endpoints brief the planner, its session is used for requests")
	f.BoolVar(&o.noMemory, "no-memory", false, "v2: do not read or update engagement memory for this target")
}

func checkV2OnlyFlags(cmd *cobra.Command) error {
	for _, name := range v2OnlyFlags {
		if cmd.Flags().Changed(name) {
			return fmt.Errorf("--%s needs --engine v2", name)
		}
	}
	return nil
}

func loadCampaignInputs(target string, o campaignInputOpts, now time.Time) (*campaign.Inputs, error) {
	opts := campaign.Options{
		AllowUnsigned: o.allowUnsigned, KeyDir: scopeOpts.keyDir,
		Window: o.window, WindowTZ: o.windowTZ, StopAt: o.stopAt, StopSeverity: o.stopSeverity,
	}
	for _, f := range []struct {
		flag, path string
		into       *[]byte
	}{{"scope-file", o.scopeFile, &opts.Scope}, {"import", o.importFile, &opts.Import}} {
		if f.path == "" {
			continue
		}
		data, err := os.ReadFile(f.path)
		if err != nil {
			return nil, fmt.Errorf("--%s: %w", f.flag, err)
		}
		if len(data) == 0 { // never treat an empty file as "no scope"
			return nil, fmt.Errorf("--%s: %s is empty", f.flag, f.path)
		}
		*f.into = data
	}
	if !o.noMemory {
		opts.MemoryDir = memory.DefaultDir()
	}
	return campaign.Load(target, opts, now)
}

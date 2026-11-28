package cli

// ffuf-parity flag spelling: `zerqon hammer -mc 200 -ac` must parse like
// `--mc 200 --ac` (see normalizeFfufFlags in root.go).

import (
	"strings"
	"testing"
)

func TestNormalizeFfufFlags(t *testing.T) {
	tests := []struct {
		name string
		in   []string
		want []string // nil = args must pass through untouched
	}{
		{
			name: "ffuf matchers and calibrate become long flags",
			in:   []string{"hammer", "-mc", "200", "-ac"},
			want: []string{"hammer", "--mc", "200", "--ac"},
		},
		{
			name: "real shorthands untouched",
			in:   []string{"hammer", "-u", "http://x/FUZZ", "-w", "list.txt", "-t", "40", "-k"},
			want: nil,
		},
		{
			name: "-of cluster becomes the long flag, -o stays shorthand",
			in:   []string{"hammer", "-of", "csv", "-o", "out.json"},
			want: []string{"hammer", "--of", "csv", "-o", "out.json"},
		},
		{
			name: "equals form rewritten with value kept",
			in:   []string{"hammer", "-mc=200,301"},
			want: []string{"hammer", "--mc=200,301"},
		},
		{
			name: "double-dash form untouched",
			in:   []string{"hammer", "--mc", "200"},
			want: nil,
		},
		{
			name: "terminator freezes the rest",
			in:   []string{"hammer", "-ac", "--", "-mc", "200"},
			want: []string{"hammer", "--ac", "--", "-mc", "200"},
		},
		{
			name: "unknown single-dash cluster left for pflag to reject",
			in:   []string{"hammer", "-zz", "1"},
			want: nil,
		},
		{
			name: "shorthand value cluster (-ofilename) untouched",
			in:   []string{"hammer", "-ofilename"},
			want: nil,
		},
		{
			name: "unknown command untouched",
			in:   []string{"definitely-not-a-command", "-mc"},
			want: nil,
		},
		{
			name: "no args untouched",
			in:   nil,
			want: nil,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := normalizeFfufFlags(rootCmd, tt.in)
			if tt.want == nil {
				if got != nil {
					t.Fatalf("expected untouched args, got %q", got)
				}
				return
			}
			if strings.Join(got, "\x00") != strings.Join(tt.want, "\x00") {
				t.Fatalf("got %q, want %q", got, tt.want)
			}
		})
	}
}

// TestHammerAcceptsFfufFlagSpelling proves the rewrite end-to-end: the
// ffuf-spelling flags parse (no "unknown shorthand flag") and the run
// reaches its own validation ("need -u URL").
func TestHammerAcceptsFfufFlagSpelling(t *testing.T) {
	t.Setenv("ZERQON_WORDLIST_DIR", t.TempDir()) // SeedDefaults must not touch the real drop folder
	defer func() {                               // hammerOpts is package-global: restore defaults
		hammerOpts.mc, hammerOpts.autocalibrate, hammerOpts.outFormat, hammerOpts.out = "", false, "json", ""
	}()
	rootCmd.SetArgs(nil)
	defer rootCmd.SetArgs(nil)
	err := run([]string{"hammer", "-mc", "200", "-ac", "-of", "csv"})
	if err == nil || !strings.Contains(err.Error(), "need -u URL") {
		t.Fatalf("expected the -u validation error (flags parsed), got: %v", err)
	}
}

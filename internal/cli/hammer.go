package cli

// zerqon hammer (v4.5 W5): the ffuf-fidelity CLI for the HAMMER engine.
// Operator-driven content discovery — the operator owns the throttle
// (-t 40, -rate 0 unlimited by default, exactly like ffuf). Results are
// records; promotion to a finding happens in the console per result.

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"os/signal"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/spf13/cobra"

	"github.com/IloveSinigang666/zerqon/internal/hammer"
	"github.com/IloveSinigang666/zerqon/internal/storage"
)

var hammerOpts struct {
	url               string
	wordlists         []string // -w path[:KEYWORD], repeatable
	method            string
	headers           []string // -H "Name: value", repeatable
	data              string
	requestFile       string
	mc                string // match status codes (comma separated)
	fc                string // filter status codes
	fs                string // filter size
	fw                string // filter words
	fl                string // filter lines
	mr                string // match regex
	fr                string // filter regex
	mt                string // match time (ms / s)
	extensions        string
	autocalibrate     bool
	threads           int
	rate              float64
	delay             float64
	timeout           int
	followRedirects   bool
	http2             bool
	proxy             string
	replayProxy       string
	clientCert        string
	clientKey         string
	insecure          bool
	stopAll           bool
	stopFifty         bool
	stopSpurious      bool
	recursion         bool
	recursionDepth    int
	recursionStrategy string
	maxtime           int
	maxtimeJob        int
	out               string
	outFormat         string
	scanID            string // zerqon extension: linked scan for console promotion
	lists             bool   // list available wordlists and exit
	allLists          bool   // merge every drop-folder .txt into one run
}

// runHammerLists seeds the starter wordlists and prints everything
// available in the drop folder (--lists discovery).
func runHammerLists() error {
	seeded := hammer.SeedDefaults()
	dir := hammer.WordlistDir()
	fmt.Printf("wordlist drop folder: %s\n", dir)
	fmt.Println("drop any .txt file here (one word per line, # comments) —")
	fmt.Println("it appears in the console and works with: zerqon hammer -w name.txt")
	if len(seeded) > 0 {
		fmt.Printf("\nseeded %d starter list(s) on this run:\n", len(seeded))
		for _, s := range seeded {
			fmt.Printf("  + %s\n", s)
		}
	}
	if entries, err := os.ReadDir(dir); err == nil {
		fmt.Println("\navailable:")
		for _, e := range entries {
			if e.IsDir() || !strings.HasSuffix(strings.ToLower(e.Name()), ".txt") {
				continue
			}
			data, rerr := os.ReadFile(filepath.Join(dir, e.Name()))
			if rerr != nil {
				continue
			}
			fmt.Printf("  %-28s %5d words\n", e.Name(), hammer.CountWords(string(data)))
		}
	}
	return nil
}

var hammerCmd = &cobra.Command{
	Use:   "hammer -u https://target/FUZZ -w words.txt",
	Short: "ffuf-style content discovery (HAMMER engine): operator-driven fuzzing",
	Long: `Fuzz a target through the HAMMER engine. FUZZ (or a custom keyword bound
with -w file:KEYWORD) marks the injection point — it can appear anywhere in
the URL, headers, body, or a raw -request file.

Defaults match ffuf: 40 threads, unlimited rate, redirects off, all
responses matched. Matched results stream to the terminal as records;
promotion to a finding happens per result in the console (jobs run from
here are persisted and visible there).

Flags accept ffuf's single-dash spelling (-mc 200 -ac -of csv) as well
as the double-dash form (--mc, --ac, --of).`,
	RunE: runHammer,
}

func runHammer(cmd *cobra.Command, _ []string) error {
	// --lists: discovery — seed starters, print the drop folder, exit
	if hammerOpts.lists {
		return runHammerLists()
	}
	// seed the starter lists so `-w admin-panels.txt` works out of the box
	_ = hammer.SeedDefaults()

	// --all-lists: one run over every drop-folder list, merged and deduped
	// by the engine (same keyword FUZZ). Not N parallel jobs — that would
	// silently multiply the operator's thread count.
	specs := hammerOpts.wordlists
	if hammerOpts.allLists {
		dir := hammer.WordlistDir()
		entries, rerr := os.ReadDir(dir)
		if rerr != nil {
			return fmt.Errorf("hammer: --all-lists: %w", rerr)
		}
		specs = nil
		for _, e := range entries {
			if e.IsDir() || !strings.HasSuffix(strings.ToLower(e.Name()), ".txt") {
				continue
			}
			specs = append(specs, e.Name())
		}
		sort.Strings(specs)
		if len(specs) == 0 {
			return fmt.Errorf("hammer: --all-lists: no .txt lists in %s", dir)
		}
		fmt.Printf("hammer: --all-lists merging %d list(s) from %s\n", len(specs), dir)
	}

	job := hammer.Job{
		Name:              "cli",
		Template:          hammer.Template{Method: hammerOpts.method, Body: hammerOpts.data},
		Mode:              hammer.ModeSniper,
		Threads:           hammerOpts.threads,
		Rate:              hammerOpts.rate,
		Timeout:           time.Duration(hammerOpts.timeout) * time.Second,
		FollowRedirects:   hammerOpts.followRedirects,
		HTTP2:             hammerOpts.http2,
		Proxy:             hammerOpts.proxy,
		ReplayProxy:       hammerOpts.replayProxy,
		ClientCert:        hammerOpts.clientCert,
		ClientKey:         hammerOpts.clientKey,
		Insecure:          hammerOpts.insecure,
		AutoCalibrate:     hammerOpts.autocalibrate,
		Recursion:         hammerOpts.recursion,
		RecursionDepth:    hammerOpts.recursionDepth,
		RecursionStrategy: hammerOpts.recursionStrategy,
		MaxTime:           time.Duration(hammerOpts.maxtime) * time.Second,
		MaxTimeJob:        time.Duration(hammerOpts.maxtimeJob) * time.Second,
		Stop: hammer.StopRules{
			AllErrors:   hammerOpts.stopAll,
			FiftyErrors: hammerOpts.stopFifty,
			Spurious:    hammerOpts.stopSpurious,
		},
		ScanID: hammerOpts.scanID,
	}
	job.Delay = time.Duration(hammerOpts.delay * float64(time.Second))

	// raw request mode (-request): keyword replacement runs over the raw
	// text, then the stdlib parses it (never raw sockets)
	if hammerOpts.requestFile != "" {
		raw, err := os.ReadFile(hammerOpts.requestFile)
		if err != nil {
			return fmt.Errorf("hammer: -request: %w", err)
		}
		job.Template.Raw = string(raw)
		job.Template.UseRaw = true
	} else {
		if hammerOpts.url == "" {
			return fmt.Errorf("hammer: need -u URL (with FUZZ) or -request FILE")
		}
		job.Template.URL = hammerOpts.url
	}
	for _, h := range hammerOpts.headers {
		i := strings.Index(h, ":")
		if i <= 0 {
			return fmt.Errorf("hammer: -H must be \"Name: value\", got %q", h)
		}
		job.Template.Headers = append(job.Template.Headers,
			hammer.KV{Name: strings.TrimSpace(h[:i]), Value: strings.TrimSpace(h[i+1:])})
	}
	// mode: multiple distinct keywords default to clusterbomb (ffuf's
	// default); a single list is sniper. Same-keyword lists merge in Plan,
	// so "all lists" is one FUZZ list regardless of the mode label.
	if len(specs) > 1 {
		job.Mode = hammer.ModeClusterbomb
	}
	for _, spec := range specs {
		path, kw := parseWordlistSpec(spec)
		words, err := hammer.ReadWordlistFile(path)
		if err != nil {
			return fmt.Errorf("hammer: -w: %w", err)
		}
		job.Wordlists = append(job.Wordlists, hammer.Wordlist{Keyword: hammer.Keyword(kw), Name: path, Path: path, Words: words})
	}
	if len(job.Wordlists) == 0 {
		return fmt.Errorf("hammer: need at least one -w wordlist")
	}
	job.Extensions = parseCommaList(hammerOpts.extensions)
	job.Rules = hammerRules()

	// launch-time validation + plan preview (never runs the requests)
	planned, err := job.Plan()
	if err != nil {
		return err
	}
	rate := "unlimited"
	if job.Rate > 0 {
		rate = fmt.Sprintf("%.1f req/s", job.Rate)
	}
	fmt.Printf("hammer: %d threads, %s, %d planned requests%s\n",
		job.Threads, rate, planned, modeNote(job))

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	// persist the job so the console sees CLI runs (best-effort: storage
	// failures never block the run)
	var st *storage.Store
	var jobID string
	if s, serr := openStore(); serr == nil {
		st = s
		defer func() { _ = st.Close() }()
		row := &storage.HammerJob{
			Name:              "cli",
			Total:             planned,
			Target:            firstWordlistURL(job),
			Template:          mustJSON(job.Template),
			Wordlists:         mustJSON(job.Wordlists),
			Mode:              string(job.Mode),
			Rules:             mustJSON(job.Rules),
			Extensions:        mustJSON(job.Extensions),
			AutoCalibrate:     job.AutoCalibrate,
			RecursionDepth:    job.RecursionDepth,
			RecursionStrategy: job.RecursionStrategy,
			Threads:           job.Threads,
			Rate:              job.Rate,
			ScanID:            job.ScanID,
		}
		if cerr := st.CreateHammerJob(row); cerr == nil {
			jobID = row.ID
		}
	}

	eng := &hammer.Engine{Job: job}
	var mu sync.Mutex
	var matched []hammer.Result
	// ffuf-style inline error lines: the attempt is visible, not silent
	eng.OnError = func(r hammer.Result) {
		fmt.Fprintf(os.Stderr, "[ERR] [%s] %s\n", r.Error, r.URL)
	}
	eng.OnResult = func(r hammer.Result) {
		if !r.Matched {
			return
		}
		mu.Lock()
		matched = append(matched, r)
		mu.Unlock()
		fmt.Printf("[%d] [%dB %dw %dl %dms] %s\n",
			r.Status, r.Size, r.Words, r.Lines, r.TimeMS, r.URL)
		if jobID != "" {
			kv := mustJSON(r.Input)
			_ = st.AddHammerResult(&storage.HammerResult{
				JobID: jobID, Position: r.Position, URL: r.URL,
				KeywordValues: kv, Status: r.Status, Size: r.Size,
				Words: r.Words, Lines: r.Lines, TimeMS: r.TimeMS,
				Matched: true, Excerpt: r.Excerpt, Location: r.Location,
			})
		}
	}

	start := time.Now()
	_, runErr := eng.Run(ctx)

	if jobID != "" {
		total, done, _, errs := eng.Progress()
		_ = st.UpdateHammerJobProgress(jobID, int(total), int(done), int(errs))
		finalStatus := "done"
		switch {
		case runErr != nil:
			finalStatus = "failed"
		case eng.Stopped() || ctx.Err() != nil:
			finalStatus = "stopped"
		}
		_ = st.FinishHammerJob(jobID, finalStatus)
	}

	elapsed := time.Since(start).Round(10 * time.Millisecond)
	if eng.Stopped() {
		fmt.Println("stopped by a stop condition (-sa/-sf/-se)")
	} else if ctx.Err() != nil {
		fmt.Println("interrupted — partial results kept")
	}
	_, _, m, e := eng.Progress()
	fmt.Printf("\n%d matched / %d requests in %s (%d errors)\n", m, done(eng), elapsed, e)

	// summary table (ffuf's final dump)
	if len(matched) > 0 {
		sort.Slice(matched, func(i, k int) bool { return matched[i].Position < matched[k].Position })
		fmt.Printf("\n%-7s %-9s %-7s %-7s %s\n", "status", "size", "words", "lines", "url")
		for _, r := range matched {
			fmt.Printf("%-7d %-9d %-7d %-7d %s\n", r.Status, r.Size, r.Words, r.Lines, r.URL)
		}
	}

	if hammerOpts.out != "" {
		if werr := writeHammerExport(hammerOpts.out, hammerOpts.outFormat, &job, matched); werr != nil {
			return werr
		}
		fmt.Printf("export written: %s\n", hammerOpts.out)
	}
	return nil
}

// parseWordlistSpec splits "path:KEYWORD". Windows paths carry colons, so
// the last colon wins only when the tail looks like a keyword (no
// separators) — "C:\lists\words.txt" stays a plain path.
func parseWordlistSpec(spec string) (string, string) {
	if i := strings.LastIndex(spec, ":"); i > 0 {
		tail := spec[i+1:]
		if tail != "" && !strings.ContainsAny(tail, `/\:`) {
			return spec[:i], tail
		}
	}
	return spec, string(hammer.DefaultKeyword)
}

func parseCommaList(s string) []string {
	if strings.TrimSpace(s) == "" {
		return nil
	}
	var out []string
	for _, p := range strings.Split(s, ",") {
		if p = strings.TrimSpace(p); p != "" {
			out = append(out, p)
		}
	}
	return out
}

// hammerRules translates the ffuf matcher/filter flags into ANDed rules.
func hammerRules() []hammer.Rule {
	var rules []hammer.Rule
	add := func(scope, value, action string) {
		if strings.TrimSpace(value) != "" {
			rules = append(rules, hammer.Rule{Scope: scope, Value: value, Action: action})
		}
	}
	add("status", hammerOpts.mc, "match")
	add("status", hammerOpts.fc, "filter")
	add("size", hammerOpts.fs, "filter")
	add("words", hammerOpts.fw, "filter")
	add("lines", hammerOpts.fl, "filter")
	add("regex", hammerOpts.mr, "match")
	add("regex", hammerOpts.fr, "filter")
	add("time", hammerOpts.mt, "match")
	return rules
}

func modeNote(job hammer.Job) string {
	if job.AutoCalibrate {
		return " (auto-calibrated)"
	}
	return ""
}

func firstWordlistURL(job hammer.Job) string { return job.Template.URL }

func done(eng *hammer.Engine) int64 {
	_, d, _, _ := eng.Progress()
	return d
}

// writeHammerExport writes matched results as json | csv | md (-o + -of).
func writeHammerExport(path, format string, job *hammer.Job, matched []hammer.Result) error {
	f := format
	if f == "" {
		f = "json"
	}
	var b strings.Builder
	switch f {
	case "csv":
		b.WriteString("position,url,status,size,words,lines,time_ms\n")
		for _, r := range matched {
			b.WriteString(fmt.Sprintf("%d,%s,%d,%d,%d,%d,%d\n",
				r.Position, csvEscape(r.URL), r.Status, r.Size, r.Words, r.Lines, r.TimeMS))
		}
	case "md":
		b.WriteString(fmt.Sprintf("# HAMMER — %s\n\n| status | size | words | lines | ms | url |\n|---|---|---|---|---|---|\n", job.Template.URL))
		for _, r := range matched {
			b.WriteString(fmt.Sprintf("| %d | %d | %d | %d | %d | %s |\n",
				r.Status, r.Size, r.Words, r.Lines, r.TimeMS, r.URL))
		}
	default:
		b.WriteString("{\n  \"job\": ")
		b.WriteString(mustJSON(*job))
		b.WriteString(",\n  \"results\": [\n")
		for i, r := range matched {
			b.WriteString("    ")
			b.WriteString(mustJSON(r))
			if i < len(matched)-1 {
				b.WriteString(",")
			}
			b.WriteString("\n")
		}
		b.WriteString("  ]\n}\n")
	}
	return os.WriteFile(path, []byte(b.String()), 0o600)
}

func csvEscape(s string) string {
	if strings.ContainsAny(s, ",\"\n") {
		return "\"" + strings.ReplaceAll(s, "\"", "\"\"") + "\""
	}
	return s
}

// mustJSON marshals v compactly; persistence and exports must never fail
// a run over a marshaling hiccup.
func mustJSON(v any) string {
	b, err := json.Marshal(v)
	if err != nil {
		return "null"
	}
	return string(b)
}

func init() {
	f := hammerCmd.Flags()
	f.StringVarP(&hammerOpts.url, "url", "u", "", "target URL with the FUZZ keyword (or -request)")
	f.StringArrayVarP(&hammerOpts.wordlists, "wordlist", "w", nil, "wordlist path (repeatable; path:KEYWORD binds a custom keyword)")
	f.StringVarP(&hammerOpts.method, "method", "X", "GET", "HTTP method")
	f.StringArrayVarP(&hammerOpts.headers, "header", "H", nil, "header \"Name: value\" (repeatable)")
	f.StringVarP(&hammerOpts.data, "data", "d", "", "request body")
	f.StringVar(&hammerOpts.requestFile, "request", "", "raw HTTP request file (keyword replacement over the raw text)")
	f.StringVar(&hammerOpts.mc, "mc", "", "match status codes, e.g. 200,301 (empty = all)")
	f.StringVar(&hammerOpts.fc, "fc", "", "filter status codes")
	f.StringVar(&hammerOpts.fs, "fs", "", "filter responses of this size (or min-max)")
	f.StringVar(&hammerOpts.fw, "fw", "", "filter responses with this word count (or min-max)")
	f.StringVar(&hammerOpts.fl, "fl", "", "filter responses with this line count (or min-max)")
	f.StringVar(&hammerOpts.mr, "mr", "", "match regex")
	f.StringVar(&hammerOpts.fr, "fr", "", "filter regex")
	f.StringVar(&hammerOpts.mt, "mt", "", "match responses slower than this (e.g. 200ms, 2s)")
	f.StringVarP(&hammerOpts.extensions, "extensions", "e", "", "extensions to fuzz, comma separated (.php,.bak)")
	f.BoolVar(&hammerOpts.autocalibrate, "ac", false, "auto-calibrate filters from random-value responses")
	f.IntVarP(&hammerOpts.threads, "threads", "t", 40, "worker threads")
	f.Float64Var(&hammerOpts.rate, "rate", 0, "requests per second (0 = unlimited)")
	f.Float64VarP(&hammerOpts.delay, "delay", "p", 0, "pause after each request, seconds")
	f.IntVar(&hammerOpts.timeout, "timeout", 10, "per-request timeout, seconds")
	f.BoolVarP(&hammerOpts.followRedirects, "follow", "r", false, "follow redirects (ffuf -r)")
	f.BoolVar(&hammerOpts.http2, "http2", false, "prefer HTTP/2 (ALPN upgrade is attempted regardless)")
	f.StringVarP(&hammerOpts.proxy, "proxy", "x", "", "proxy URL")
	f.StringVar(&hammerOpts.replayProxy, "replay-proxy", "", "re-send matched requests through this proxy for capture")
	f.StringVar(&hammerOpts.clientCert, "cert", "", "client certificate (PEM)")
	f.StringVar(&hammerOpts.clientKey, "key", "", "client key (PEM)")
	f.BoolVarP(&hammerOpts.insecure, "insecure", "k", false, "skip TLS verification")
	f.BoolVar(&hammerOpts.stopAll, "sa", false, "stop on all error responses")
	f.BoolVar(&hammerOpts.stopFifty, "sf", false, "stop when >95% of responses are server errors")
	f.BoolVar(&hammerOpts.stopSpurious, "se", false, "stop on spurious errors")
	f.BoolVar(&hammerOpts.recursion, "recursion", false, "recurse into matched directories/redirects")
	f.IntVar(&hammerOpts.recursionDepth, "recursion-depth", 0, "recursion depth (0 = off)")
	f.StringVar(&hammerOpts.recursionStrategy, "recursion-strategy", "default", "default (directory paths) | redirect")
	f.IntVar(&hammerOpts.maxtime, "maxtime", 0, "whole-run wall clock, seconds (0 = off)")
	f.IntVar(&hammerOpts.maxtimeJob, "maxtime-job", 0, "per-job wall clock, seconds (0 = off)")
	f.StringVarP(&hammerOpts.out, "out", "o", "", "write matched results to this file")
	f.StringVar(&hammerOpts.outFormat, "of", "json", "export format: json | csv | md")
	f.StringVar(&hammerOpts.scanID, "scan", "", "link to a scan id so console promotion works")
	f.BoolVar(&hammerOpts.lists, "lists", false, "list available wordlists (seeds the built-in starters) and exit")
	f.BoolVar(&hammerOpts.allLists, "all-lists", false, "merge every .txt in the wordlist drop folder into one run")
	rootCmd.AddCommand(hammerCmd)
}

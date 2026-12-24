package hammer

// W2 test matrix (plan zerqon-v45-hammer): mode math, keyword replacement
// (URL/header/body/raw-parsed), every matcher/filter scope, auto-
// calibration, extension matrix, recursion cap + strategy, stop conditions
// (sa/sf/se), rate limiter active only when set, honest thread saturation,
// HTTP/2 upgrade, client-cert path.

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"fmt"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func wordlist(kw Keyword, words ...string) []Wordlist {
	return []Wordlist{{Keyword: kw, Name: "test", Words: words}}
}

// ---------- mode math ----------

func TestPlanCombosModeMath(t *testing.T) {
	// sniper: one wordlist, one keyword → one combo per word
	combos, err := (&Job{Mode: ModeSniper, Wordlists: wordlist("FUZZ", "a", "b", "c")}).planCombos()
	if err != nil || len(combos) != 3 {
		t.Fatalf("sniper 3×1: %d combos, err %v", len(combos), err)
	}
	// sniper: word × every keyword position (first list's words)
	j := &Job{Mode: ModeSniper, Wordlists: []Wordlist{
		{Keyword: "FUZZ", Words: []string{"a", "b", "c"}},
		{Keyword: "K2", Words: []string{"x"}},
	}}
	combos, err = j.planCombos()
	if err != nil || len(combos) != 6 {
		t.Fatalf("sniper 3×2 positions: %d combos, err %v", len(combos), err)
	}
	// pitchfork: list i feeds keyword i, stops at shortest
	j = &Job{Mode: ModePitchfork, Wordlists: []Wordlist{
		{Keyword: "FUZZ", Words: []string{"a", "b", "c"}},
		{Keyword: "K2", Words: []string{"x", "y"}},
	}}
	combos, err = j.planCombos()
	if err != nil || len(combos) != 2 {
		t.Fatalf("pitchfork min(3,2): %d combos, err %v", len(combos), err)
	}
	if combos[0]["FUZZ"] != "a" || combos[0]["K2"] != "x" || combos[1]["FUZZ"] != "b" || combos[1]["K2"] != "y" {
		t.Fatalf("pitchfork pairing wrong: %v %v", combos[0], combos[1])
	}
	// clusterbomb: cartesian product
	j = &Job{Mode: ModeClusterbomb, Wordlists: []Wordlist{
		{Keyword: "FUZZ", Words: []string{"a", "b"}},
		{Keyword: "K2", Words: []string{"x", "y", "z"}},
	}}
	combos, err = j.planCombos()
	if err != nil || len(combos) != 6 {
		t.Fatalf("clusterbomb 2×3: %d combos, err %v", len(combos), err)
	}
	seen := map[string]bool{}
	for _, c := range combos {
		seen[c["FUZZ"]+"|"+c["K2"]] = true
	}
	if len(seen) != 6 {
		t.Fatalf("clusterbomb pairs not distinct: %v", seen)
	}
	// clusterbomb cap refuses absurd totals
	big := make([]string, 100)
	for i := range big {
		big[i] = fmt.Sprintf("w%d", i)
	}
	j = &Job{Mode: ModeClusterbomb, Wordlists: []Wordlist{
		{Keyword: "FUZZ", Words: big}, {Keyword: "K2", Words: big},
		{Keyword: "K3", Words: big}, {Keyword: "K4", Words: big},
	}}
	if _, err := j.planCombos(); err == nil {
		t.Fatal("clusterbomb cap did not fire on 10^8 total")
	}
	// unknown mode refused
	if _, err := (&Job{Mode: "wat", Wordlists: wordlist("FUZZ", "a")}).planCombos(); err == nil {
		t.Fatal("unknown mode accepted")
	}
	// empty wordlist refused
	if _, err := (&Job{Mode: ModeSniper, Wordlists: wordlist("FUZZ")}).planCombos(); err == nil {
		t.Fatal("empty wordlist accepted")
	}
}

// ---------- extension matrix ----------

func TestPlanCombosExtensionMatrix(t *testing.T) {
	j := &Job{Mode: ModeSniper, Extensions: []string{".php", ".bak"},
		Wordlists: wordlist("FUZZ", "admin")}
	combos, err := j.planCombos()
	if err != nil {
		t.Fatal(err)
	}
	got := map[string]bool{}
	for _, c := range combos {
		got[c["FUZZ"]] = true
	}
	for _, want := range []string{"admin", "admin.php", "admin.bak"} {
		if !got[want] {
			t.Fatalf("extension matrix missing %q (got %v)", want, got)
		}
	}
	if len(combos) != 3 {
		t.Fatalf("want 3 (word + 2 exts), got %d", len(combos))
	}
}

// ---------- keyword replacement ----------

func TestApplyTemplateReplacesEverywhere(t *testing.T) {
	j := &Job{
		Template: Template{
			Method: "post",
			URL:    "https://h.test/FUZZ?q=K2",
			Headers: []KV{
				{Name: "X-A", Value: "v-FUZZ"},
				{Name: "X-B", Value: "v-K2"},
			},
			Body: "u=FUZZ&p=K2",
		},
		Wordlists: []Wordlist{
			{Keyword: "FUZZ", Words: []string{"admin"}},
			{Keyword: "K2", Words: []string{"7"}},
		},
	}
	method, u, headers, body := j.applyTemplate(j.Template.URL,
		map[Keyword]string{"FUZZ": "admin", "K2": "7"})
	if method != "POST" {
		t.Fatalf("method: %q", method)
	}
	if u != "https://h.test/admin?q=7" {
		t.Fatalf("url: %q", u)
	}
	if len(headers) != 2 || headers[0].Value != "v-admin" || headers[1].Value != "v-7" {
		t.Fatalf("headers: %v", headers)
	}
	if body != "u=admin&p=7" {
		t.Fatalf("body: %q", body)
	}
}

func TestApplyTemplateRawRequest(t *testing.T) {
	j := &Job{
		Template: Template{
			UseRaw: true,
			URL:    "https://base.example/ignored",
			Raw:    "POST /login HTTP/1.1\r\nHost: rawhost.example\r\nContent-Type: application/x-www-form-urlencoded\r\n\r\nu=FUZZ",
		},
		Wordlists: wordlist("FUZZ", "admin"),
	}
	method, u, headers, body := j.applyTemplate(j.Template.URL, map[Keyword]string{"FUZZ": "admin"})
	if method != "POST" {
		t.Fatalf("method: %q", method)
	}
	// the raw request's Host header wins over the base URL's host
	if u != "https://rawhost.example/login" {
		t.Fatalf("raw url: %q", u)
	}
	if body != "u=admin" {
		t.Fatalf("raw body: %q", body)
	}
	foundCT := false
	for _, h := range headers {
		if h.Name == "Content-Type" {
			foundCT = true
		}
	}
	if !foundCT {
		t.Fatalf("raw headers lost: %v", headers)
	}
}

// ---------- matcher/filter scopes ----------

func TestEvaluateRuleScopes(t *testing.T) {
	r := Result{Status: 200, Size: 100, Words: 20, Lines: 5, TimeMS: 250}
	body := []byte("welcome to the SECRET panel")

	cases := []struct {
		name  string
		rules []Rule
		want  bool
	}{
		{"no rules matches everything (ffuf default)", nil, true},
		{"match status hit", []Rule{{"status", "200", "match"}}, true},
		{"match status miss", []Rule{{"status", "404", "match"}}, false},
		{"match status list", []Rule{{"status", "200,301", "match"}}, true},
		{"filter size hit declines", []Rule{{"size", "100", "filter"}}, false},
		{"filter size miss keeps", []Rule{{"size", "99", "filter"}}, true},
		{"filter size range hit", []Rule{{"size", "90-110", "filter"}}, false},
		{"filter size range miss", []Rule{{"size", "101-200", "filter"}}, true},
		{"match words hit", []Rule{{"words", "20", "match"}}, true},
		{"match words miss", []Rule{{"words", "21", "match"}}, false},
		{"match lines hit", []Rule{{"lines", "5", "match"}}, true},
		{"filter lines hit", []Rule{{"lines", "5", "filter"}}, false},
		{"regex hit", []Rule{{"regex", "SECRET", "match"}}, true},
		{"regex miss", []Rule{{"regex", "ABSENT", "match"}}, false},
		{"time above floor", []Rule{{"time", "200ms", "match"}}, true},
		{"time below floor", []Rule{{"time", "300ms", "match"}}, false},
		{"status_class filter same class", []Rule{{"status_class", "2xx", "filter"}}, false},
		{"status_class filter other class", []Rule{{"status_class", "4xx", "filter"}}, true},
		{"AND: match ok + filter hit declines",
			[]Rule{{"status", "200", "match"}, {"size", "100", "filter"}}, false},
		{"AND: match ok + filter miss keeps",
			[]Rule{{"status", "200", "match"}, {"size", "101", "filter"}}, true},
		{"AND: match miss + filter miss declines",
			[]Rule{{"status", "404", "match"}, {"size", "999", "filter"}}, false},
	}
	for _, tc := range cases {
		eng := &Engine{Job: Job{Rules: tc.rules}}
		if got := eng.evaluate(r, body); got != tc.want {
			t.Errorf("%s: got %v want %v", tc.name, got, tc.want)
		}
	}
}

// ---------- live engine behavior ----------

func newTestJob(srvURL string, words ...string) Job {
	return Job{
		Template:  Template{URL: srvURL + "/FUZZ"},
		Wordlists: wordlist("FUZZ", words...),
		Mode:      ModeSniper,
		Threads:   4,
		Timeout:   5 * time.Second,
	}
}

func matchedURLs(res []Result) []string {
	var out []string
	for _, r := range res {
		if r.Matched {
			out = append(out, r.URL)
		}
	}
	return out
}

func TestRunAutoCalibrationFiltersNoise(t *testing.T) {
	noise := strings.Repeat("nothing here ", 10) // stable ~130-byte 404 page
	seen := map[string]bool{}
	var mu sync.Mutex
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		seen[r.URL.Path] = true
		mu.Unlock()
		if r.URL.Path == "/admin" {
			_, _ = w.Write([]byte("ADMIN PANEL SECRET CONTENT"))
			return
		}
		w.WriteHeader(http.StatusNotFound)
		_, _ = w.Write([]byte(noise))
	}))
	defer srv.Close()

	eng := &Engine{Job: newTestJob(srv.URL, "admin", "foo", "bar", "baz")}
	eng.Job.AutoCalibrate = true
	res, err := eng.Run(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if len(eng.calibFilters) == 0 {
		t.Fatal("auto-calibration generated no filters")
	}
	got := matchedURLs(res)
	if len(got) != 1 || !strings.HasSuffix(got[0], "/admin") {
		t.Fatalf("calibration failed to isolate /admin: %v", got)
	}
	for _, p := range []string{"/foo", "/bar", "/baz"} {
		if !seen[p] {
			t.Fatalf("noise path %s was never requested", p)
		}
	}
}

func TestRunExtensionMatrixRequests(t *testing.T) {
	var mu sync.Mutex
	seen := map[string]bool{}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		seen[r.URL.Path] = true
		mu.Unlock()
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()

	eng := &Engine{Job: newTestJob(srv.URL, "admin")}
	eng.Job.Extensions = []string{".php", ".bak"}
	if _, err := eng.Run(context.Background()); err != nil {
		t.Fatal(err)
	}
	for _, p := range []string{"/admin", "/admin.php", "/admin.bak"} {
		if !seen[p] {
			t.Fatalf("extension path %s never requested (saw %v)", p, seen)
		}
	}
}

func TestRunRecursionDefaultStrategyAndCap(t *testing.T) {
	var mu sync.Mutex
	seen := map[string]bool{}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		seen[r.URL.Path] = true
		mu.Unlock()
		if strings.HasSuffix(r.URL.Path, "/") {
			_, _ = w.Write([]byte("directory listing"))
			return
		}
		w.WriteHeader(http.StatusNotFound)
	}))
	defer srv.Close()

	eng := &Engine{Job: newTestJob(srv.URL, "admin/", "static/")}
	eng.Job.Recursion = true
	eng.Job.RecursionDepth = 1 // cap: children fuzzed once, no deeper
	res, err := eng.Run(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if len(res) != 2+4 { // 2 top-level matches + 2 children × 2 words
		t.Fatalf("recursion result count: %d", len(res))
	}
	mu.Lock()
	defer mu.Unlock()
	if !seen["/admin/admin/"] || !seen["/static/static/"] {
		t.Fatalf("children not fuzzed (saw %v)", seen)
	}
	if seen["/admin/admin/admin/"] {
		t.Fatal("recursion exceeded the depth cap")
	}
}

func TestRunRecursionRedirectStrategy(t *testing.T) {
	var mu sync.Mutex
	seen := map[string]bool{}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		seen[r.URL.Path] = true
		mu.Unlock()
		if r.URL.Path == "/old" {
			w.Header().Set("Location", "/new/")
			w.WriteHeader(http.StatusMovedPermanently)
			return
		}
		_, _ = w.Write([]byte("content"))
	}))
	defer srv.Close()

	eng := &Engine{Job: newTestJob(srv.URL, "old")}
	eng.Job.Recursion = true
	eng.Job.RecursionDepth = 1
	eng.Job.RecursionStrategy = "redirect"
	eng.Job.Rules = []Rule{{Scope: "status", Value: "301", Action: "match"}}
	if _, err := eng.Run(context.Background()); err != nil {
		t.Fatal(err)
	}
	mu.Lock()
	defer mu.Unlock()
	if !seen["/new/old"] {
		t.Fatalf("redirect recursion did not fuzz the redirect target (saw %v)", seen)
	}
}

func TestRunStopConditions(t *testing.T) {
	t.Run("sa stops on first error response", func(t *testing.T) {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.WriteHeader(http.StatusInternalServerError)
		}))
		defer srv.Close()
		eng := &Engine{Job: newTestJob(srv.URL, thirtyWords()...)}
		eng.Job.Threads = 1 // deterministic order
		eng.Job.Stop = StopRules{AllErrors: true}
		res, err := eng.Run(context.Background())
		if err != nil {
			t.Fatal(err)
		}
		if !eng.Stopped() {
			t.Fatal("-sa did not stop the run")
		}
		if len(res) > 2 {
			t.Fatalf("-sa let %d results through before stopping", len(res))
		}
	})

	t.Run("sf stops when >95% server errors", func(t *testing.T) {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.WriteHeader(http.StatusInternalServerError)
		}))
		defer srv.Close()
		eng := &Engine{Job: newTestJob(srv.URL, thirtyWords()...)}
		eng.Job.Threads = 1
		eng.Job.Stop = StopRules{FiftyErrors: true}
		res, err := eng.Run(context.Background())
		if err != nil {
			t.Fatal(err)
		}
		if !eng.Stopped() {
			t.Fatal("-sf did not stop the run")
		}
		if len(res) < 18 || len(res) > 26 {
			t.Fatalf("-sf stopped at %d results (want ~20, sample threshold)", len(res))
		}
	})

	t.Run("se stops on spurious errors", func(t *testing.T) {
		// The error must land AFTER ≥5 successes (-se's sample precondition),
		// and request order is not controllable from word order (semaphore
		// wakeup order is unspecified) - so the SERVER counts: the first 6
		// requests succeed, everything after is dropped. Dropping EVERY
		// later request (not just one) matters: the client transport
		// silently retries a replayable GET whose kept-alive connection
		// died, and a single-shot trigger would let the retry succeed and
		// the error never surface.
		var served atomic.Int64
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if served.Add(1) > 6 {
				// drop the connection without a response → transport error
				hj, ok := w.(http.Hijacker)
				if ok {
					conn, _, _ := hj.Hijack()
					_ = conn.Close()
					return
				}
			}
			_, _ = w.Write([]byte("ok"))
		}))
		defer srv.Close()
		eng := &Engine{Job: newTestJob(srv.URL, thirtyWords()...)}
		eng.Job.Threads = 1
		eng.Job.Stop = StopRules{Spurious: true}
		res, err := eng.Run(context.Background())
		if err != nil {
			t.Fatal(err)
		}
		if !eng.Stopped() {
			t.Fatal("-se did not stop the run")
		}
		if len(res) > 10 {
			t.Fatalf("-se let the run run on (%d results)", len(res))
		}
	})
}

func thirtyWords() []string {
	words := make([]string, 30)
	for i := range words {
		words[i] = fmt.Sprintf("word%02d", i)
	}
	return words
}

func TestRunRateLimiterOnlyWhenSet(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte("ok"))
	}))
	defer srv.Close()

	// unlimited (-rate 0, ffuf default): 8 requests finish fast. The
	// ceiling is generous on purpose: under full-suite parallel load a
	// quiet localhost round-trip set can take hundreds of ms of WALL time.
	// The signal is the contrast with the paced run below, not the ceiling.
	eng := &Engine{Job: newTestJob(srv.URL, "a", "b", "c", "d", "e", "f", "g", "h")}
	eng.Job.Threads = 40
	start := time.Now()
	if _, err := eng.Run(context.Background()); err != nil {
		t.Fatal(err)
	}
	if d := time.Since(start); d > 2*time.Second {
		t.Fatalf("unlimited run paced (%v) - limiter active without -rate", d)
	}

	// paced (-rate 20/s): 8 requests need ≥ 7 × 50ms ≈ 350ms
	eng = &Engine{Job: newTestJob(srv.URL, "a", "b", "c", "d", "e", "f", "g", "h")}
	eng.Job.Threads = 40
	eng.Job.Rate = 20
	start = time.Now()
	if _, err := eng.Run(context.Background()); err != nil {
		t.Fatal(err)
	}
	if d := time.Since(start); d < 250*time.Millisecond {
		t.Fatalf("rate-20 run too fast (%v) - limiter not pacing", d)
	}
}

func TestRunThreadpoolSaturatesHonestly(t *testing.T) {
	var cur, peak atomic.Int64
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		c := cur.Add(1)
		for {
			p := peak.Load()
			if c <= p || peak.CompareAndSwap(p, c) {
				break
			}
		}
		time.Sleep(50 * time.Millisecond)
		cur.Add(-1)
		_, _ = w.Write([]byte("ok"))
	}))
	defer srv.Close()

	eng := &Engine{Job: newTestJob(srv.URL, thirtyWords()...)}
	eng.Job.Threads = 8
	res, err := eng.Run(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if len(res) != 30 {
		t.Fatalf("lost results: %d/30", len(res))
	}
	if p := peak.Load(); p > 8 {
		t.Fatalf("thread pool exceeded -t: peak concurrency %d > 8", p)
	}
	if p := peak.Load(); p < 2 {
		t.Fatalf("thread pool never parallelized: peak %d", p)
	}
}

func TestRunHTTP2Upgrade(t *testing.T) {
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte("served over " + r.Proto))
	}))
	srv.EnableHTTP2 = true
	srv.StartTLS()
	defer srv.Close()

	eng := &Engine{Job: newTestJob(srv.URL, "a", "b")}
	eng.Job.Insecure = true // trust the test server's self-signed cert
	res, err := eng.Run(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	sawH2 := false
	for _, r := range res {
		if strings.Contains(r.Excerpt, "HTTP/2.0") {
			sawH2 = true
		}
	}
	if !sawH2 {
		t.Fatal("ALPN HTTP/2 upgrade did not happen")
	}
}

func TestRunRedirectsOffByDefault(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/old" {
			w.Header().Set("Location", "/new")
			w.WriteHeader(http.StatusMovedPermanently)
			return
		}
		_, _ = w.Write([]byte("landed"))
	}))
	defer srv.Close()

	// ffuf default: don't follow - the 301 with Location is the record
	eng := &Engine{Job: newTestJob(srv.URL, "old")}
	res, err := eng.Run(context.Background())
	if err != nil || len(res) != 1 || res[0].Status != 301 || res[0].Location != "/new" {
		t.Fatalf("default redirect handling: %+v err %v", res, err)
	}
	// -r follows
	eng = &Engine{Job: newTestJob(srv.URL, "old")}
	eng.Job.FollowRedirects = true
	res, err = eng.Run(context.Background())
	if err != nil || len(res) != 1 || res[0].Status != 200 {
		t.Fatalf("follow-redirects: %+v err %v", res, err)
	}
}

func TestRunMaxTimeJobWallClock(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		time.Sleep(50 * time.Millisecond)
		_, _ = w.Write([]byte("ok"))
	}))
	defer srv.Close()

	eng := &Engine{Job: newTestJob(srv.URL, thirtyWords()...)}
	eng.Job.Threads = 1
	eng.Job.MaxTimeJob = 120 * time.Millisecond
	start := time.Now()
	res, err := eng.Run(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if d := time.Since(start); d > 2*time.Second {
		t.Fatalf("max-time-job wall clock ignored (%v)", d)
	}
	if len(res) >= 30 {
		t.Fatal("max-time-job did not cut the run short")
	}
}

func TestRunRecordsProgress(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte("ok"))
	}))
	defer srv.Close()
	eng := &Engine{Job: newTestJob(srv.URL, "a", "b", "c", "d")}
	if _, err := eng.Run(context.Background()); err != nil {
		t.Fatal(err)
	}
	total, done, matched, errs := eng.Progress()
	if total != 4 || done != 4 || matched != 4 || errs != 0 {
		t.Fatalf("progress: total=%d done=%d matched=%d errors=%d", total, done, matched, errs)
	}
}

// ---------- transport options ----------

func TestClientCertPath(t *testing.T) {
	// self-signed keypair on disk; client() must load it into the TLS config
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "hammer-client-test"},
		NotBefore:             time.Now().Add(-time.Minute),
		NotAfter:              time.Now().Add(time.Hour),
		KeyUsage:              x509.KeyUsageDigitalSignature | x509.KeyUsageCertSign,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth, x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	certPath := filepath.Join(dir, "client.pem")
	keyPath := filepath.Join(dir, "key.pem")
	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	keyDER, err := x509.MarshalECPrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER})
	if err := os.WriteFile(certPath, certPEM, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(keyPath, keyPEM, 0o600); err != nil {
		t.Fatal(err)
	}

	eng := &Engine{Job: Job{ClientCert: certPath, ClientKey: keyPath}}
	client, err := eng.client()
	if err != nil {
		t.Fatalf("client cert load: %v", err)
	}
	tr := client.Transport.(*http.Transport)
	if len(tr.TLSClientConfig.Certificates) != 1 {
		t.Fatal("client certificate not loaded into the TLS config")
	}
	// broken paths refuse to start
	eng = &Engine{Job: Job{ClientCert: filepath.Join(dir, "nope.pem"), ClientKey: keyPath}}
	if _, err := eng.client(); err == nil {
		t.Fatal("missing client cert accepted")
	}
}

func TestReadWordlistFile(t *testing.T) {
	dir := t.TempDir()
	p := filepath.Join(dir, "words.txt")
	if err := os.WriteFile(p, []byte("# comment\r\nadmin\r\n\r\nbackup\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	words, err := ReadWordlistFile(p)
	if err != nil {
		t.Fatal(err)
	}
	if len(words) != 2 || words[0] != "admin" || words[1] != "backup" {
		t.Fatalf("wordlist parse: %q", words)
	}
}

func TestPlanMergesSameKeywordLists(t *testing.T) {
	// "run all lists at once": same-keyword bindings become one deduped list
	job := Job{
		Template: Template{URL: "http://example.test/FUZZ"},
		Wordlists: []Wordlist{
			{Keyword: "FUZZ", Name: "a", Words: []string{"admin", "backup"}},
			{Keyword: "FUZZ", Name: "b", Words: []string{"backup", "config", "admin"}},
		},
		Mode:    ModeClusterbomb,
		Threads: 4,
	}
	planned, err := job.Plan()
	if err != nil {
		t.Fatal(err)
	}
	if planned != 3 {
		t.Fatalf("merged plan: %d requests (want 3 unique words)", planned)
	}
	if len(job.Wordlists) != 1 {
		t.Fatalf("same-keyword lists not merged: %d entries", len(job.Wordlists))
	}
	got := job.Wordlists[0].Words
	want := []string{"admin", "backup", "config"}
	if len(got) != len(want) {
		t.Fatalf("merged words: %q", got)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Fatalf("merged words order: %q", got)
		}
	}

	// distinct keywords stay separate (pitchfork/clusterbomb semantics)
	two := Job{
		Template: Template{URL: "http://example.test/FUZZ/BAK"},
		Wordlists: []Wordlist{
			{Keyword: "FUZZ", Name: "a", Words: []string{"x", "y"}},
			{Keyword: "BAK", Name: "b", Words: []string{"1", "2"}},
		},
		Mode:    ModeClusterbomb,
		Threads: 4,
	}
	if n, err := two.Plan(); err != nil || n != 4 {
		t.Fatalf("distinct keywords: plan=%d err=%v (want 4)", n, err)
	}
}

func TestRunEmitsTransportErrors(t *testing.T) {
	// bind a port, close it, and fuzz it: the attempt must surface through
	// OnError (the live console shows ffuf-style ERR lines)
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := l.Addr().String()
	l.Close()

	job := Job{
		Template:  Template{URL: "http://" + addr + "/FUZZ"},
		Wordlists: wordlist("FUZZ", "one", "two"),
		Mode:      ModeSniper,
		Threads:   2,
		Timeout:   2 * time.Second,
	}
	var mu sync.Mutex
	var errs []Result
	eng := &Engine{Job: job}
	eng.OnError = func(r Result) {
		mu.Lock()
		errs = append(errs, r)
		mu.Unlock()
	}
	if _, err := eng.Run(context.Background()); err != nil {
		t.Fatal(err)
	}
	if len(errs) != 2 {
		t.Fatalf("OnError fired %d times (want 2)", len(errs))
	}
	for _, r := range errs {
		if r.Error == "" || r.Status != 0 || r.URL == "" {
			t.Fatalf("bad error result: %+v", r)
		}
	}
	_, done, _, progressErrs := eng.Progress()
	if done != 2 || progressErrs != 2 {
		t.Fatalf("progress after errors: done=%d errors=%d", done, progressErrs)
	}
}

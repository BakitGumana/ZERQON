package recon

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/pem"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"

	"github.com/IloveSinigang666/zerqon/internal/core"
	"github.com/IloveSinigang666/zerqon/internal/detection"
)

// findingRecorder collects findings produced by the detection pipeline.
type findingRecorder struct {
	mu    sync.Mutex
	items []*core.Finding
}

func (r *findingRecorder) sink() *detection.Sink {
	return &detection.Sink{VerifyRounds: 2, OnFinding: func(f *core.Finding) {
		r.mu.Lock()
		defer r.mu.Unlock()
		r.items = append(r.items, f)
	}}
}

func (r *findingRecorder) all() []*core.Finding {
	r.mu.Lock()
	defer r.mu.Unlock()
	return append([]*core.Finding{}, r.items...)
}

func TestSecretsDetectsAWSKey(t *testing.T) {
	// The AWS docs example key, split so secret scanners do not match this
	// source; the runtime value matches the detection pattern exactly.
	awsKey := "AKIA" + "IOSFODNN7EXAMPLE"
	page := `<html><body><script>const config={key:"` + awsKey + `",region:"eu-west-1"};</script></body></html>`
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(page))
	}))
	defer ts.Close()

	mc, _ := testHarness(t, ts.URL)
	rec := &findingRecorder{}
	mc.Finder = rec.sink()

	if err := (Secrets{}).Run(context.Background(), mc); err != nil {
		t.Fatal(err)
	}
	got := rec.all()
	if len(got) != 1 {
		t.Fatalf("expected 1 finding, got %d: %+v", len(got), got)
	}
	if got[0].Severity != core.SevCritical || got[0].Verdict != core.VerdictVulnerable {
		t.Errorf("bad finding: %s %s", got[0].Severity, got[0].Verdict)
	}
}

func TestSecretsCleanPage(t *testing.T) {
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(`<html><body><p>Nothing secret here.</p></body></html>`))
	}))
	defer ts.Close()

	mc, _ := testHarness(t, ts.URL)
	rec := &findingRecorder{}
	mc.Finder = rec.sink()

	if err := (Secrets{}).Run(context.Background(), mc); err != nil {
		t.Fatal(err)
	}
	if got := rec.all(); len(got) != 0 {
		t.Errorf("clean page must produce no findings, got %d", len(got))
	}
}

// genKeyPEM generates a fresh PKCS#8 RSA key PEM (synthetic, local).
func genKeyPEM(t *testing.T) string {
	t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	der, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	return string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der}))
}

// secretsScan fetches body from a one-page test server and returns the
// verified findings.
func secretsScan(t *testing.T, body string) []*core.Finding {
	t.Helper()
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(body))
	}))
	defer ts.Close()

	mc, _ := testHarness(t, ts.URL)
	rec := &findingRecorder{}
	mc.Finder = rec.sink()

	if err := (Secrets{}).Run(context.Background(), mc); err != nil {
		t.Fatal(err)
	}
	return rec.all()
}

// The exact false positive that started this work: a bundle carrying the
// JOSE library's PEM format check must not produce ANY finding.
func TestSecretsJOSEStyleBundleSuppressed(t *testing.T) {
	jose := `const PEM="-----BEGIN PRIVATE KEY-----";` +
		`function importPKCS8(k){if(!k.startsWith(PEM))throw new TypeError("invalid PEM");}` +
		`function exportPKCS8(k){return PEM+k;}` +
		`function generateKeyPair(){return crypto.subtle.generateKey({name:"ECDSA"},true,["sign"]);}` +
		`const t=process.env.BLOB_READ_WRITE_TOKEN;` +
		`const re=/-----BEGIN PRIVATE KEY-----/;`
	if got := secretsScan(t, jose); len(got) != 0 {
		t.Fatalf("JOSE-style validator bundle must produce no findings, got %d: %+v", len(got), got)
	}
}

// A structurally valid (synthetic) key embedded in a bundle is reported at
// High with parsed-type evidence - Critical is never claimed from a pattern.
func TestSecretsEmbeddedKeyHighNotCritical(t *testing.T) {
	keyPEM := genKeyPEM(t)
	got := secretsScan(t, `<html><script>var KEY="`+strings.ReplaceAll(keyPEM, "\n", "\\n")+`";</script></html>`)
	if len(got) != 1 {
		t.Fatalf("expected 1 finding, got %d: %+v", len(got), got)
	}
	f := got[0]
	if f.Severity != core.SevHigh || f.Verdict != core.VerdictVulnerable {
		t.Errorf("want high/vulnerable, got %s/%s", f.Severity, f.Verdict)
	}
	if !strings.Contains(f.Title, "rsa") {
		t.Errorf("title should name the key type: %s", f.Title)
	}
	// the material must never appear in any output field
	mid := keyPEM[200:260]
	for _, field := range []string{f.Title, f.Description, f.Remediation} {
		if strings.Contains(field, mid) {
			t.Errorf("finding leaks key material: %s", field)
		}
	}
	for _, ev := range f.Evidence {
		if strings.Contains(ev.Content, mid) {
			t.Errorf("evidence leaks key material: %s", ev.Content)
		}
	}
	if !strings.Contains(f.Description, "validated locally") {
		t.Errorf("description should state local validation: %s", f.Description)
	}
}

// A header followed by truncated DER is informational and honest about not
// being an exploit claim.
func TestSecretsIncompleteKeyInfo(t *testing.T) {
	got := secretsScan(t, `<html><body>-----BEGIN PRIVATE KEY-----
MIIB
-----END PRIVATE KEY-----</body></html>`)
	if len(got) != 1 {
		t.Fatalf("expected 1 finding, got %d: %+v", len(got), got)
	}
	f := got[0]
	if f.Severity != core.SevInfo {
		t.Errorf("incomplete block must be info, got %s", f.Severity)
	}
	if f.Verdict != core.VerdictInconclusive {
		t.Errorf("observation must never assert vulnerable, got %s", f.Verdict)
	}
}

// Docs placeholders and template values keep the page clean.
func TestSecretsKeyPlaceholderSuppressed(t *testing.T) {
	body := `<html><body>
	-----BEGIN PRIVATE KEY-----
	<your generated key here>
	-----END PRIVATE KEY-----
	</body></html>`
	if got := secretsScan(t, body); len(got) != 0 {
		t.Fatalf("placeholder key must be suppressed, got %d: %+v", len(got), got)
	}
}

// The generic password rule no longer flags env references or templates.
func TestSecretsGenericRulesSkipTemplates(t *testing.T) {
	body := `<html><body><script>
	const pw = "your_password_here";
	const pw2 = process.env.ADMIN_PASSWORD;
	const apiKey = "REDACTED_BY_SCANNER";
	</script></body></html>`
	if got := secretsScan(t, body); len(got) != 0 {
		t.Fatalf("template/env values must be suppressed, got %d: %+v", len(got), got)
	}
}

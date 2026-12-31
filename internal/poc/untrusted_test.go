package poc

import (
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

// Captured bytes are untrusted: none may become shell syntax, a curl file
// read, or extra template keys.
func TestArtifactsContainUntrustedInput(t *testing.T) {
	req := &Request{
		Method: "GET;touch${IFS}pwned;", URL: "http://app.example.test/a'b",
		Headers: []Header{{Name: "@/etc/passwd", Value: "x"}, {Name: "X", Value: "$(id)'`id`"}},
		Body:    "a\rcode:\r  - engine: [sh]\u0085evil: 1",
	}
	curl := Curl(req)
	if !strings.Contains(curl, "-X 'GET;touch${IFS}pwned;'") || strings.Contains(curl, "@/etc/passwd") {
		t.Errorf("curl: %s", curl)
	}
	if n := Nuclei(req); strings.ContainsAny(n, "\r\u0085") {
		t.Errorf("raw line break reached the template: %q", n)
	}
	sh, err := exec.LookPath("bash")
	if err != nil {
		t.Skip("bash not installed")
	}
	dir := t.TempDir()
	c := exec.Command(sh, "-c", "curl() { :; }\n"+curl)
	c.Dir = dir
	if out, err := c.CombinedOutput(); err != nil {
		t.Skipf("bash unusable: %v %s", err, out)
	}
	if ents, _ := os.ReadDir(dir); len(ents) != 0 {
		t.Fatal("captured method executed as shell")
	}
}

func TestSetOrigin(t *testing.T) {
	req, err := ParseRequest([]byte("GET /p?q=1 HTTP/1.1\r\nHost: evil.example.test\r\n\r\n"))
	if err != nil {
		t.Fatal(err)
	}
	if err := req.SetOrigin("https://app.example.test:8443/ignored"); err != nil {
		t.Fatal(err)
	}
	if req.URL != "https://app.example.test:8443/p?q=1" || !strings.Contains(string(marshalRequest(req)), "Host: evil.example.test\r\n") {
		t.Fatalf("%+v", req)
	}
}

func TestMinimizeKeepsContentLengthHonest(t *testing.T) {
	req := &Request{Method: "POST", URL: "http://a.test/", Body: "PAYLOAD-" + strings.Repeat("x", 56),
		Headers: []Header{{Name: "Content-Length", Value: "64"}}}
	m, err := Minimize(req, func(b []byte) (bool, error) {
		return strings.Contains(string(b), "PAYLOAD") && strings.Contains(string(b), "Content-Length"), nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(m.Minimized, "Content-Length: 8\r\n") {
		t.Fatalf("stale length:\n%s", m.Minimized)
	}
}

// The generated script must run, over plain HTTP and TLS, byte for byte.
func TestPythonReproducerRuns(t *testing.T) {
	py, err := exec.LookPath("python")
	if err != nil {
		if py, err = exec.LookPath("python3"); err != nil {
			t.Skip("python not installed")
		}
	}
	if exec.Command(py, "-c", "import ssl").Run() != nil {
		t.Skip("python unusable")
	}
	body := "q=\"\\\xff\x00é"
	h := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		w.Header().Set("Connection", "close")
		if string(b) == body && r.Host != "" {
			_, _ = w.Write([]byte("EXACT"))
		}
	})
	plain, tls := httptest.NewServer(h), httptest.NewTLSServer(h)
	defer plain.Close()
	defer tls.Close()
	for _, base := range []string{plain.URL, tls.URL} {
		path := filepath.Join(t.TempDir(), "poc.py")
		if err := os.WriteFile(path, []byte(Python(&Request{Method: "POST", URL: base + "/x", Body: body})), 0o600); err != nil {
			t.Fatal(err)
		}
		if out, err := exec.Command(py, path).CombinedOutput(); err != nil || !strings.Contains(string(out), "EXACT") {
			t.Errorf("%s: err=%v out=%s", base, err, out)
		}
	}
}

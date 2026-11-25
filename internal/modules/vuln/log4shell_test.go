package vuln

// v4 E1: log4shell tests. The OOB listener runs on localhost; the
// "vulnerable app" simulates the JNDI callback by making an HTTP request to
// the listener with the canary Host (exactly how oob_test.go drives hits).

import (
	"context"
	"net/http"
	"net/http/httptest"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/IloveSinigang666/zerqon/internal/core"
	"github.com/IloveSinigang666/zerqon/internal/oob"
)

func TestLog4ShellConfirmedViaOOB(t *testing.T) {
	l := oob.New("127.0.0.1:0")
	l.Domain = "canary.test"
	if err := l.Start(); err != nil {
		t.Fatal(err)
	}
	defer l.Close()

	jndiHostRe := regexp.MustCompile(`://([^/}]+)`)

	// the vulnerable app: any input containing ${jndi: triggers a "LDAP
	// lookup" simulated as an HTTP request to the canary host
	app := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		ua := r.Header.Get("X-Api-Version")
		q := r.URL.Query().Get("id")
		for _, candidate := range []string{ua, q} {
			if strings.Contains(candidate, "${jndi:") {
				if m := jndiHostRe.FindStringSubmatch(candidate); m != nil {
					req, _ := http.NewRequest("GET", "http://"+l.Addr()+"/callback", nil)
					req.Host = m[1] // subdomain form: the canary id is the Host
					_, _ = http.DefaultClient.Do(req)
				}
			}
		}
		_, _ = w.Write([]byte("<html>ok</html>"))
	}))
	defer app.Close()

	mc, rec := vulnHarness(t, app.URL)
	mc.Settings.OOBDomain = "canary.test"
	mc.Shared.OOB = l
	seedParam(mc, app.URL+"/item", "id")

	if err := (Log4Shell{}).Run(context.Background(), mc); err != nil {
		t.Fatal(err)
	}
	found := false
	for _, f := range rec.all() {
		if kindOf(f) == "log4shell-jndi" {
			found = true
			if f.Verdict != core.VerdictVulnerable {
				t.Fatalf("verdict = %v, want vulnerable (OOB-confirmed)", f.Verdict)
			}
		}
	}
	if !found {
		t.Fatalf("log4shell-jndi finding missing, got %d findings", len(rec.all()))
	}
}

func TestLog4ShellSkipsWithoutOOB(t *testing.T) {
	app := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte("<html>ok</html>"))
	}))
	defer app.Close()

	mc, rec := vulnHarness(t, app.URL)
	// no OOBDomain / no listener: must skip honestly, zero findings
	if err := (Log4Shell{}).Run(context.Background(), mc); err != nil {
		t.Fatal(err)
	}
	if n := len(rec.all()); n != 0 {
		t.Fatalf("log4shell without OOB must not fire, got %d findings", n)
	}
	_ = time.Second // keep time import honest if assertions change
}

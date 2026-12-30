package vuln

import (
	"context"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/BakitGumana/zerqon/internal/core"
	"github.com/BakitGumana/zerqon/internal/egress"
)

// TestAPIDiscoveryExposedSpec verifies an open OpenAPI spec is flagged.
func TestAPIDiscoveryExposedSpec(t *testing.T) {
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/openapi.json" {
			_, _ = w.Write([]byte(`{"openapi":"3.0.0","info":{"title":"t"},"paths":{}}`))
			return
		}
		w.WriteHeader(404)
	}))
	defer ts.Close()

	mc, rec := vulnHarness(t, ts.URL)
	if err := (APIDiscovery{}).Run(context.Background(), mc); err != nil {
		t.Fatal(err)
	}
	got := rec.all()
	if len(got) == 0 {
		t.Fatal("expected an exposed API spec finding")
	}
	if !strings.Contains(got[0].Title, "API documentation") {
		t.Errorf("title=%q", got[0].Title)
	}
}

// TestCloudBucketListing points the bucket-probe list at a fake S3.
func TestCloudBucketListing(t *testing.T) {
	orig := cloudTargets
	defer func() { cloudTargets = orig }()

	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/bucket/myshop-backup" {
			_, _ = w.Write([]byte(`<?xml?><ListBucketResult><Contents><Key>a.zip</Key></Contents></ListBucketResult>`))
			return
		}
		w.WriteHeader(404)
	}))
	defer ts.Close()
	cloudTargets = func(name string) []string {
		return []string{ts.URL + "/bucket/" + name}
	}

	s := core.DefaultSettings()
	s.Target = "https://myshop.com"
	mc, rec := vulnHarnessWithSettings(t, &s)
	// The bucket probes dial the local fake S3 (127.0.0.1) while the scan
	// target is the named myshop.com - register the fixture host with the
	// dial guard, exactly as a runner registers a multi-host scope.
	if hg, ok := mc.Client.(interface{ EgressGuard() *egress.Guard }); ok {
		hg.EgressGuard().TargetHost("127.0.0.1")
	}
	if err := (Cloud{}).Run(context.Background(), mc); err != nil {
		t.Fatal(err)
	}
	got := rec.all()
	if len(got) == 0 {
		t.Fatal("expected a bucket listing finding")
	}
	if !strings.Contains(got[0].Title, "myshop-backup") {
		t.Errorf("title=%q", got[0].Title)
	}
}

// TestEmailSecurityMissingRecords injects fake DNS answers.
func TestEmailSecurityMissingRecords(t *testing.T) {
	s := core.DefaultSettings()
	s.Target = "https://myshop.com"
	mc, rec := vulnHarnessWithSettings(t, &s)
	m := EmailSecurity{
		LookupTXT: func(host string) ([]string, error) { return nil, nil }, // no records
		LookupMX:  func(host string) ([]*net.MX, error) { return nil, nil },
	}
	if err := m.Run(context.Background(), mc); err != nil {
		t.Fatal(err)
	}
	got := rec.all()
	if len(got) < 2 {
		t.Fatalf("expected SPF + DMARC findings, got %d", len(got))
	}
	if !strings.Contains(got[0].Title+got[1].Title, "SPF") {
		t.Errorf("expected an SPF finding, titles: %q / %q", got[0].Title, got[1].Title)
	}
}

// TestEmailSecurityGoodConfig verifies protected domains produce no findings.
func TestEmailSecurityGoodConfig(t *testing.T) {
	s := core.DefaultSettings()
	s.Target = "https://myshop.com"
	mc, rec := vulnHarnessWithSettings(t, &s)
	m := EmailSecurity{
		LookupTXT: func(host string) ([]string, error) {
			if host == "_dmarc.myshop.com" {
				return []string{"v=DMARC1; p=reject"}, nil
			}
			return []string{"v=spf1 include:_spf.myshop.com -all"}, nil
		},
		LookupMX: func(host string) ([]*net.MX, error) {
			return []*net.MX{{Host: "mail.myshop.com", Pref: 10}}, nil
		},
	}
	if err := m.Run(context.Background(), mc); err != nil {
		t.Fatal(err)
	}
	if got := rec.all(); len(got) != 0 {
		t.Fatalf("protected domain should produce no findings, got %d", len(got))
	}
}

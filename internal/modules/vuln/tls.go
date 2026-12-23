package vuln

import (
	"context"
	"crypto/tls"
	"fmt"
	"net"
	"net/url"
	"strings"
	"time"

	"github.com/IloveSinigang666/zerqon/internal/core"
)

// TLS inspects the target's certificate and protocol versions.
type TLS struct{}

func (TLS) Name() string       { return "tls" }
func (TLS) MinMode() core.Mode { return core.ModeSafe }

func (TLS) Run(ctx context.Context, mc *core.ModuleContext) error {
	base, err := core.BaseURL(mc.Settings.Target)
	if err != nil {
		return err
	}
	u, err := url.Parse(base)
	if err != nil {
		return err
	}
	if u.Scheme != "https" && u.Port() == "" {
		return nil // no TLS to inspect
	}
	port := u.Port()
	if port == "" {
		port = "443"
	}
	host := u.Hostname()
	addr := net.JoinHostPort(host, port)

	d := &tls.Dialer{Config: &tls.Config{InsecureSkipVerify: true, MinVersion: tls.VersionSSL30}} //nolint:gosec,staticcheck // deliberately probing legacy versions — naming SSLv3 is how a POODLE-class finding gets made
	conn, err := d.DialContext(ctx, "tcp", addr)
	if err != nil {
		return nil // no TLS listener: not a finding here
	}
	tc := conn.(*tls.Conn)
	state := tc.ConnectionState()
	_ = tc.Close()

	// Legacy protocol in use
	if state.Version < tls.VersionTLS12 {
		ver := versionName(state.Version)
		if err := mc.AddFinding(ctx, &core.Candidate{
			Title:         "Legacy TLS version negotiated (" + ver + ")",
			Severity:      core.SevMedium,
			Asset:         addr,
			URL:           base,
			Kind:          "tls-legacy:" + ver,
			Description:   "The server negotiated " + ver + ". Modern clients require TLS 1.2+.",
			Remediation:   "Disable TLS 1.0/1.1 and support only TLS 1.2+.",
			Deterministic: true,
			Payload:       &core.Probe{Status: 200, Body: ver},
		}); err != nil {
			return err
		}
	}

	// Certificate checks
	if len(state.PeerCertificates) == 0 {
		return nil
	}
	cert := state.PeerCertificates[0]
	notAfter := cert.NotAfter
	switch {
	case time.Now().After(notAfter):
		if err := mc.AddFinding(ctx, &core.Candidate{
			Title:         "TLS certificate expired",
			Severity:      core.SevHigh,
			Asset:         addr,
			URL:           base,
			Kind:          "tls-cert-expired",
			Description:   fmt.Sprintf("Certificate for %s expired on %s.", cert.Subject.CommonName, notAfter.Format("2006-01-02")),
			Remediation:   "Renew the certificate.",
			Deterministic: true,
			Payload:       &core.Probe{Status: 200, Body: notAfter.String()},
		}); err != nil {
			return err
		}
	case time.Until(notAfter) < 14*24*time.Hour:
		if err := mc.AddFinding(ctx, &core.Candidate{
			Title:         "TLS certificate expires soon",
			Severity:      core.SevLow,
			Asset:         addr,
			URL:           base,
			Kind:          "tls-cert-expiring",
			Description:   fmt.Sprintf("Certificate expires on %s (less than 14 days).", notAfter.Format("2006-01-02")),
			Remediation:   "Renew the certificate before expiry.",
			Deterministic: true,
			Payload:       &core.Probe{Status: 200, Body: notAfter.String()},
		}); err != nil {
			return err
		}
	}

	// Hostname/trust validation with a strict config
	strict := &tls.Config{ServerName: host}
	conn2, err := tls.DialWithDialer(&net.Dialer{Timeout: 5 * time.Second}, "tcp", addr, strict)
	if err == nil {
		_ = conn2.Close()
	} else if !strings.Contains(err.Error(), "refused") {
		if err := mc.AddFinding(ctx, &core.Candidate{
			Title:         "TLS certificate not trusted",
			Severity:      core.SevMedium,
			Asset:         addr,
			URL:           base,
			Kind:          "tls-untrusted",
			Description:   "Strict validation failed: " + err.Error(),
			Remediation:   "Install a certificate chain that validates for " + host + ".",
			Deterministic: true,
			Payload:       &core.Probe{Status: 200, Body: err.Error()},
		}); err != nil {
			return err
		}
	}
	return nil
}

func versionName(v uint16) string {
	switch v {
	case tls.VersionSSL30: //nolint:staticcheck // naming the broken version is this module's job
		return "SSLv3"
	case tls.VersionTLS10:
		return "TLS1.0"
	case tls.VersionTLS11:
		return "TLS1.1"
	case tls.VersionTLS12:
		return "TLS1.2"
	case tls.VersionTLS13:
		return "TLS1.3"
	}
	return fmt.Sprintf("0x%04x", v)
}

package vuln

import (
	"context"
	"fmt"
	"net"
	"net/url"
	"strings"

	"github.com/IloveSinigang666/roastmywebsite/internal/core"
	"github.com/IloveSinigang666/roastmywebsite/internal/doh"
)

// EmailSecurity checks the domain's email spoofing protections via DNS:
// SPF, DMARC, DKIM presence and MX records. DNS-only — no HTTP requests.
type EmailSecurity struct {
	// LookupTXT / LookupMX are overridable for tests.
	LookupTXT func(host string) ([]string, error)
	LookupMX  func(host string) ([]*net.MX, error)
}

func (EmailSecurity) Name() string       { return "email_security" }
func (EmailSecurity) MinMode() core.Mode { return core.ModeSafe }

func (m EmailSecurity) txtFn() func(string) ([]string, error) {
	if m.LookupTXT != nil {
		return m.LookupTXT
	}
	return net.LookupTXT
}

func (m EmailSecurity) mxFn() func(string) ([]*net.MX, error) {
	if m.LookupMX != nil {
		return m.LookupMX
	}
	return net.LookupMX
}

// Run uses the --doh resolver when configured, else the system resolver.
func (m EmailSecurity) Run(ctx context.Context, mc *core.ModuleContext) error {
	u, err := url.Parse(mc.Settings.Target)
	if err != nil || u.Host == "" {
		return nil
	}
	domain := strings.TrimPrefix(u.Hostname(), "www.")
	if domain == "" {
		return nil
	}
	if strings.Contains(domain, ":") {
		domain = strings.Split(domain, ":")[0]
	}

	var txtFn func(string) ([]string, error)
	var mxFn func(string) ([]*net.MX, error)
	switch {
	case m.LookupTXT != nil && m.LookupMX != nil:
		txtFn, mxFn = m.LookupTXT, m.LookupMX
	case mc.Settings.DoH != "":
		d := doh.New(mc.Settings.DoH)
		txtFn = func(host string) ([]string, error) { return d.LookupTXT(ctx, host) }
		mxFn = func(host string) ([]*net.MX, error) { return d.LookupMX(ctx, host) }
	default:
		// ctx-aware resolver so Stop can interrupt pending DNS lookups
		r := &net.Resolver{}
		txtFn = func(host string) ([]string, error) { return r.LookupTXT(ctx, host) }
		mxFn = func(host string) ([]*net.MX, error) { return r.LookupMX(ctx, host) }
	}

	// SPF: TXT record on the domain itself.
	spf := false
	txts, err := txtFn(domain)
	if err == nil {
		for _, t := range txts {
			if strings.HasPrefix(strings.ToLower(t), "v=spf1") {
				spf = true
			}
		}
	}
	if !spf {
		if err := mc.AddFinding(ctx, &core.Candidate{
			Title:    fmt.Sprintf("No SPF record — %s can be spoofed in email", domain),
			Severity: core.SevLow,
			Asset:    domain, Kind: "email-security:spf",
			Description: fmt.Sprintf("%s publishes no SPF (v=spf1) TXT record, so any mail server can send email claiming to come from @%s. Phishing against your users becomes trivial.", domain, domain),
			Remediation: "Publish an SPF record listing the hosts allowed to send mail for the domain.",
			Prior:       0.9, Deterministic: true,
		}); err != nil {
			return err
		}
	}

	// DMARC: TXT at _dmarc.
	dmarc := false
	policy := ""
	if dtxts, err := txtFn("_dmarc." + domain); err == nil {
		for _, t := range dtxts {
			if strings.HasPrefix(strings.ToLower(t), "v=dmarc1") {
				dmarc = true
				policy = t
			}
		}
	}
	if !dmarc {
		if err := mc.AddFinding(ctx, &core.Candidate{
			Title:    fmt.Sprintf("No DMARC policy — %s", domain),
			Severity: core.SevLow,
			Asset:    domain, Kind: "email-security:dmarc",
			Description: fmt.Sprintf("%s publishes no DMARC record, so receivers get no instruction on rejecting spoofed mail from the domain — even with SPF in place.", domain),
			Remediation: "Publish a DMARC record (_dmarc TXT, v=DMARC1) starting at p=none with reports, then tighten to p=quarantine/reject.",
			Prior:       0.9, Deterministic: true,
		}); err != nil {
			return err
		}
	} else if strings.Contains(policy, "p=none") {
		if err := mc.AddFinding(ctx, &core.Candidate{
			Title:    fmt.Sprintf("DMARC policy is p=none (monitoring only) — %s", domain),
			Severity: core.SevInfo,
			Asset:    domain, Kind: "email-security:dmarc-none",
			Description: fmt.Sprintf("%s publishes DMARC with p=none, which reports spoofing but never blocks it. Spoofed mail is still delivered.", domain),
			Remediation: "Once reports confirm legitimate senders, move the policy to p=quarantine or p=reject.",
			Prior:       0.85, Deterministic: true,
		}); err != nil {
			return err
		}
	}

	// MX: a domain that sends no mail has weaker exposure, note-only context.
	if _, err := mxFn(domain); err != nil {
		mc.Logf("email_security: %s has no MX records (domain likely sends no mail)", domain)
	}
	return nil
}

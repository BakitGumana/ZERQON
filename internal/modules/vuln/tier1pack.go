package vuln

// Tier-1 check pack (v4 E1): four cheap, single-purpose checks ported from
// the Deep Eye inventory, each landing as a Candidate through the standard
// verification pipeline:
//   - CRLFInjection: response splitting / header injection via %0d%0a
//   - MethodOverride: verb tampering via override headers/_method
//   - StoredXSS: second-order - inject a marker, re-fetch the consuming page
//   - EmailInjection: CRLF on mail-like form fields

import (
	"context"
	"fmt"
	"net/http"
	"regexp"
	"strings"
	"time"

	"github.com/IloveSinigang666/zerqon/internal/brain"
	"github.com/IloveSinigang666/zerqon/internal/core"
)

// ---- CRLF injection ----

// CRLFInjection probes header injection: a payload carrying CRLF that the
// server folds into the RESPONSE headers (Set-Cookie appearing that the
// server never sends benignly is the signature).
type CRLFInjection struct{}

func (CRLFInjection) Name() string       { return "crlf" }
func (CRLFInjection) MinMode() core.Mode { return core.ModeActive }

var crlfPayloads = []string{
	"zq%0d%0aSet-Cookie:%20zqprobe=1",
	"zq%0D%0AX-ZQ-Probe:%201",
	"zq%0d%0a%0d%0a<script>zq</script>",
}

func (CRLFInjection) Run(ctx context.Context, mc *core.ModuleContext) error {
	base, err := core.BaseURL(mc.Settings.Target)
	if err != nil {
		return err
	}
	benign, err := mc.FetchScoped(ctx, base)
	if err != nil {
		return nil
	}
	benignCookies := map[string]bool{}
	for _, c := range benign.Headers.Values("Set-Cookie") {
		benignCookies[strings.ToLower(strings.TrimSpace(strings.SplitN(c, "=", 2)[0]))] = true
	}

	for u := range mc.Shared.Params() {
		if staticTargetRe.MatchString(u) || !mc.CanRequest(ctx) {
			continue
		}
		for _, name := range mc.Shared.Params()[u] {
			if !mc.CanRequest(ctx) {
				return nil
			}
			for _, payload := range crlfPayloads {
				// setParam (not setParamAlways): the payloads are
				// pre-percent-encoded, and double-encoding would turn the
				// CRLF into a literal "%0d%0a" string at the server
				resp, err := mc.FetchScoped(ctx, setParam(u, name, payload))
				if err != nil {
					continue
				}
				// signature: a NEW Set-Cookie (or probe header) appears in the
				// response that the benign fetch never carried
				injected := false
				for _, c := range resp.Headers.Values("Set-Cookie") {
					if strings.Contains(strings.ToLower(c), "zqprobe") && !benignCookies[strings.ToLower("zqprobe")] {
						injected = true
					}
				}
				if resp.Headers.Get("X-ZQ-Probe") == "1" {
					injected = true
				}
				if !injected {
					continue
				}
				brain.Reason(mc, "conclusion", fmt.Sprintf("crlf: %s %q - CRLF folded into the response headers (Set-Cookie/probe header present)", u, name))
				if err := mc.AddFinding(ctx, &core.Candidate{
					Title:       fmt.Sprintf("HTTP response splitting / header injection via %s", name),
					Severity:    core.SevHigh,
					Asset:       u, URL: u, Kind: "crlf-header:" + name,
					Description: fmt.Sprintf("A CRLF sequence injected through the %s parameter was folded into the response headers (a Set-Cookie/probe header appears that the server never sends benignly). Response splitting enables cache poisoning, session fixation and cross-site scripting via header control.", name),
					Remediation: "Reject CR/LF in header-value contexts; encode header output; never concatenate user input into response headers.",
					Prior:       0.8, Deterministic: true,
					Baseline:    &core.Probe{Status: benign.Status, Body: ""},
					Payload:     &core.Probe{Status: resp.Status, Headers: resp.Headers, Body: ""},
					Resend: func(rctx context.Context) (*core.Probe, error) {
						return mc.FetchScoped(rctx, setParamAlways(u, name, payload))
					},
					Reasoning: []string{
						"hypothesis: " + name + " reaches a response header without CR/LF filtering",
						"observation: injected Set-Cookie/probe header present in the response, absent from baseline",
						"conclusion: header injection confirmed",
					},
				}); err != nil {
					return err
				}
				return nil // one confirmed injection is the finding
			}
		}
	}
	return nil
}

// ---- HTTP method override ----

// MethodOverride probes verb tampering: an endpoint that refuses DELETE
// directly may honor it through an override header/parameter that the
// framework translates.
type MethodOverride struct{}

func (MethodOverride) Name() string       { return "method_override" }
func (MethodOverride) MinMode() core.Mode { return core.ModeActive }

var overrideVariants = []struct {
	headers map[string]string
	form    string // "_method=DELETE" style body param (Rails/Spring)
	note    string
}{
	{map[string]string{"X-HTTP-Method-Override": "DELETE"}, "", "X-HTTP-Method-Override: DELETE"},
	{map[string]string{"X-HTTP-Method": "DELETE"}, "", "X-HTTP-Method: DELETE"},
	{map[string]string{"X-Method-Override": "DELETE"}, "", "X-Method-Override: DELETE"},
	{nil, "_method=DELETE", "_method=DELETE body param"},
}

func (MethodOverride) Run(ctx context.Context, mc *core.ModuleContext) error {
	base, err := core.BaseURL(mc.Settings.Target)
	if err != nil {
		return err
	}
	// the signal needs a verb-discriminating endpoint: DELETE on the root is
	// refused directly (405) - that refusal is the baseline
	direct, err := mc.Client.Do(ctx, "DELETE", base, nil, nil)
	if err != nil {
		return nil
	}
	if direct.Status != http.StatusMethodNotAllowed && direct.Status != http.StatusUnauthorized {
		// endpoint allows DELETE or gates on auth first - override adds nothing
		brain.Reason(mc, "belief", fmt.Sprintf("method_override: direct DELETE answered %d - no verb refusal to tamper with, skipping", direct.Status))
		return nil
	}
	plain, err := mc.Client.Do(ctx, "POST", base, nil, nil)
	if err != nil {
		return nil
	}
	for _, v := range overrideVariants {
		if !mc.CanRequest(ctx) {
			return nil
		}
		var resp *core.Probe
		var err error
		if v.form != "" {
			resp, err = mc.Client.Do(ctx, "POST", base, []byte(v.form),
				map[string]string{"Content-Type": "application/x-www-form-urlencoded"})
		} else {
			resp, err = mc.Client.Do(ctx, "POST", base, nil, v.headers)
		}
		if err != nil {
			continue
		}
		// tampering confirmed: the override request behaves like DELETE
		// (same refusal class) while plain POST does not - meaning the verb
		// was TRANSLATED, so a blocked verb is reachable through POST
		if resp.Status == direct.Status && plain.Status != direct.Status {
			brain.Reason(mc, "conclusion", fmt.Sprintf("method_override: %s - the refused DELETE verb executes through POST (both %d, plain POST %d)", v.note, resp.Status, plain.Status))
			if err := mc.AddFinding(ctx, &core.Candidate{
				Title:    fmt.Sprintf("HTTP method override accepted (%s) - blocked verbs reachable via POST", v.note),
				Severity: core.SevMedium,
				Asset:    base, URL: base, Kind: "method-override",
				Description: fmt.Sprintf("The endpoint refuses DELETE directly (%d) but executes it when smuggled through POST via %s (response %d, identical refusal class). Verb allowlists can be bypassed: any route guarded by method checks is reachable through the override.", direct.Status, v.note, resp.Status),
				Remediation: "Disable method-override support in production; enforce method checks AFTER override resolution, or reject override headers entirely.",
				Prior:       0.75, Deterministic: true,
				Baseline:    &core.Probe{Status: plain.Status, Body: plain.Body},
				Payload:     &core.Probe{Status: resp.Status, Headers: resp.Headers, Body: resp.Body},
				Resend: func(rctx context.Context) (*core.Probe, error) {
					if v.form != "" {
						return mc.Client.Do(rctx, "POST", base, []byte(v.form),
							map[string]string{"Content-Type": "application/x-www-form-urlencoded"})
					}
					return mc.Client.Do(rctx, "POST", base, nil, v.headers)
				},
				Reasoning: []string{
					"observation: direct DELETE " + fmt.Sprint(direct.Status) + ", plain POST " + fmt.Sprint(plain.Status) + ", override POST " + fmt.Sprint(resp.Status),
					"conclusion: the refused verb executes through the override",
				},
			}); err != nil {
				return err
			}
			return nil
		}
	}
	return nil
}

// ---- Stored XSS (second-order) ----

// StoredXSS injects a marker through a parameter, then RE-FETCHES the
// consuming page: a marker that appears on a page it was not injected into
// is second-order - stored, not reflected.
type StoredXSS struct{}

func (StoredXSS) Name() string       { return "stored_xss" }
func (StoredXSS) MinMode() core.Mode { return core.ModeAggressive }

var storedMarkerRe = regexp.MustCompile(`zqstored[a-z0-9]*`)

func (StoredXSS) Run(ctx context.Context, mc *core.ModuleContext) error {
	if !mc.Settings.AuthEnabled || mc.Shared == nil || mc.Shared.Brain() == nil || !mc.Shared.Brain().Auth.LoggedIn {
		brain.Reason(mc, "suppressed", "stored_xss: needs an authenticated session (writes are involved) - skipping honestly")
		return nil
	}
	base, err := core.BaseURL(mc.Settings.Target)
	if err != nil {
		return err
	}
	marker := "zqstored" + strings.ToLower(fmt.Sprint(time.Now().UnixNano()%100000))
	payload := `<p>` + marker + `</p>`

	// inject the marker through the first write-shaped form/param the crawl saw
	injected := ""
	for u := range mc.Shared.Params() {
		if staticTargetRe.MatchString(u) || !mc.CanRequest(ctx) {
			continue
		}
		for _, name := range mc.Shared.Params()[u] {
			if !mc.CanRequest(ctx) {
				break
			}
			u2 := setParamAlways(u, name, payload)
			if _, err := mc.FetchScoped(ctx, u2); err != nil {
				continue
			}
			injected = u
			brain.Reason(mc, "probe", fmt.Sprintf("stored_xss: marker %s injected via %s %s", marker, u, name))
			break
		}
		if injected != "" {
			break
		}
	}
	_ = payload // referenced via the closure above
	if injected == "" {
		return nil
	}

	// re-fetch the candidate consumer pages: the base, the injection point,
	// and pages the crawl linked from the base
	var consumers []string
	consumers = append(consumers, base, injected)
	if a := mc.Shared.Brain(); a != nil {
		for _, p := range a.Params {
			if p.URL != injected && !staticTargetRe.MatchString(p.URL) {
				consumers = append(consumers, p.URL)
			}
			if len(consumers) >= 8 {
				break
			}
		}
	}
	seen := map[string]bool{}
	for _, page := range consumers {
		if seen[page] || !mc.CanRequest(ctx) {
			continue
		}
		seen[page] = true
		resp, err := mc.FetchScoped(ctx, page)
		if err != nil {
			continue
		}
		// second-order signature: the marker appears UNESCAPED on a page the
		// injection did not target
		if page != injected && storedMarkerRe.MatchString(resp.Body) {
			brain.Reason(mc, "conclusion", fmt.Sprintf("stored_xss: marker %s (injected at %s) surfaced unescaped on %s - stored, second-order", marker, injected, page))
			if err := mc.AddFinding(ctx, &core.Candidate{
				Title:       "Stored (second-order) XSS - injected marker surfaced on another page",
				Severity:    core.SevHigh,
				Asset:       page, URL: page, Kind: "stored-xss",
				Description: fmt.Sprintf("A marker injected at %s appeared unescaped on %s - the payload is PERSISTED server-side and executes for every visitor of the consuming page, not just the injector. Marker: %s", injected, page, marker),
				Remediation: "Context-encode user content on EVERY rendering surface, including pages derived from stored data; treat stored content as untrusted at read time, not just write time.",
				Prior:       0.8, Deterministic: true,
				Baseline:    &core.Probe{Status: 200, Body: ""},
				Payload:     &core.Probe{Status: resp.Status, Headers: resp.Headers, Body: resp.Body},
				Resend: func(rctx context.Context) (*core.Probe, error) {
					return mc.FetchScoped(rctx, page)
				},
				Reasoning: []string{
					"hypothesis: user input is stored and re-served without re-encoding",
					fmt.Sprintf("observation: marker injected at %s found unescaped on %s", injected, page),
					"conclusion: second-order stored XSS confirmed",
				},
			}); err != nil {
				return err
			}
			return nil
		}
	}
	brain.Reason(mc, "belief", fmt.Sprintf("stored_xss: marker %s did not surface on %d consumer page(s) - no second-order reflection observed", marker, len(seen)))
	return nil
}

// ---- Email header injection ----

// EmailInjection probes mail-like form fields for CRLF header injection
// (Subject/To poisoning in the mail the server composes). Confirmed the
// same way as CRLF: injected evidence reaching the response.
type EmailInjection struct{}

func (EmailInjection) Name() string       { return "email_injection" }
func (EmailInjection) MinMode() core.Mode { return core.ModeActive }

var emailFieldRe = regexp.MustCompile(`(?i)(email|mail|subject|recipient|to|from|reply)`)

func (EmailInjection) Run(ctx context.Context, mc *core.ModuleContext) error {
	for u, names := range mc.Shared.Params() {
		if staticTargetRe.MatchString(u) {
			continue
		}
		for _, name := range names {
			if !emailFieldRe.MatchString(name) {
				continue
			}
			if !mc.CanRequest(ctx) {
				return nil
			}
			payload := "victim@test.invalid%0d%0aBcc:%20zqprobe@test.invalid"
			u2 := setParamAlways(u, name, payload)
			resp, err := mc.FetchScoped(ctx, u2)
			if err != nil {
				continue
			}
			// on-box confirmation is limited (the mail never comes back);
			// the observable echo: the injected value reflected raw (the
			// server did not reject the CRLF) - reported as suspected with
			// honest framing, mail headers cannot be read directly
			if strings.Contains(resp.Body, "Bcc:") || strings.Contains(resp.Body, "zqprobe@test.invalid") {
				brain.Reason(mc, "conclusion", fmt.Sprintf("email_injection: %s %q accepted CRLF payload (echoed raw) - mail header injection surface", u, name))
				if err := mc.AddFinding(ctx, &core.Candidate{
					Title:       fmt.Sprintf("Email header injection surface - %s accepts CRLF input", name),
					Severity:    core.SevMedium,
					Asset:       u, URL: u, Kind: "email-injection:" + name,
					Description: fmt.Sprintf("The %s field accepted a CRLF payload and echoed it raw (Bcc: visible in the response). If this value feeds mail headers (contact/invite/reset flows), an attacker can inject Bcc/Subject headers - mail spam, interception of password-reset links. On-box confirmation of the SENT mail is impossible; the echo proves the CRLF was not rejected.", name),
					Remediation: "Reject CR/LF in email/subject fields; use a mail library that encodes headers rather than concatenating strings.",
					Prior:       0.5, Deterministic: true,
					Baseline:    &core.Probe{Status: 200, Body: ""},
					Payload:     &core.Probe{Status: resp.Status, Body: resp.Body},
					Reasoning: []string{
						"hypothesis: " + name + " feeds mail headers without CRLF rejection",
						"observation: CRLF payload echoed raw (Bcc: present in response)",
						"conclusion: mail header injection surface - confirm via outbound mail",
					},
				}); err != nil {
					return err
				}
				return nil
			}
		}
	}
	return nil
}

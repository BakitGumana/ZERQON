package evidence

// The retest certificate (P1): the signed, timestamped artifact that turns
// the retest loop into a deliverable. A client hands it to the developer;
// it states what was originally proven (evidence hash chain), what the
// replay did NOW, and the verdict - fixed only when the original payload
// no longer fires AND the benign control still responds clean. A WAF that
// blocks everything is cannot_confirm, never a fix.

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"strings"
	"time"

	"github.com/BakitGumana/zerqon/internal/traffic"
)

// RetestCertificate is one finding's signed retest artifact.
type RetestCertificate struct {
	FindingID string        `json:"finding_id"`
	Title     string        `json:"title"`
	URL       string        `json:"url,omitempty"`
	Severity  Severity      `json:"severity"`
	Verdict   Verdict       `json:"verdict"` // the finding's verdict at retest time
	At        time.Time     `json:"at"`
	Result    RetestOutcome `json:"result"`
	Reason    string        `json:"reason"`
	// OriginalHash chains the certificate to the ORIGINAL proof: the
	// digest of the bound evidence rows the retest measured against.
	OriginalHash string `json:"original_evidence_hash,omitempty"`
	// Replayed / ControlBound record what the retest actually did.
	Replayed     bool `json:"replayed"`
	ControlBound bool `json:"control_bound"`
	// Signature is HMAC-SHA256 (hex) over the canonical certificate body.
	Signature string `json:"signature,omitempty"`
}

// canonicalBody is what the signature covers: every field except the
// signature itself, JSON-encoded so text cannot move across a field
// boundary and leave the signed bytes unchanged.
func (c RetestCertificate) canonicalBody() []byte {
	c.Signature = ""
	c.At = c.At.UTC()
	b, _ := json.Marshal(c) // strings, bools and a time: cannot fail
	return append([]byte("zerqon-retest-certificate/v2\n"), b...)
}

// Sign seals the certificate with HMAC-SHA256 over the canonical body.
func (c *RetestCertificate) Sign(key []byte) {
	mac := hmac.New(sha256.New, key)
	_, _ = mac.Write(c.canonicalBody())
	c.Signature = hex.EncodeToString(mac.Sum(nil))
}

// VerifySignature reports whether the certificate's signature is intact
// for the given key. An unsigned certificate never verifies.
func (c RetestCertificate) VerifySignature(key []byte) bool {
	if c.Signature == "" {
		return false
	}
	sig, err := hex.DecodeString(c.Signature)
	if err != nil {
		return false
	}
	mac := hmac.New(sha256.New, key)
	_, _ = mac.Write(c.canonicalBody())
	return hmac.Equal(sig, mac.Sum(nil))
}

// BuildRetestCertificate re-runs the finding's OWN differential (Phase
// 1.3): replay the bound attack exchange AND the benign control, judge the
// quote against both FRESH responses, and compare the control's status
// against its captured status. Sealed, never prose-derived. insecure skips
// TLS verification; the (signed) reason then says so.
func BuildRetestCertificate(v *Verifier, findingID string, at time.Time, insecure bool) (*RetestCertificate, error) {
	f, err := v.Store().GetFinding(context.Background(), findingID)
	if err != nil {
		return nil, fmt.Errorf("certificate: finding: %w", err)
	}
	rows, err := v.Store().ListEvidence(context.Background(), findingID)
	if err != nil {
		return nil, fmt.Errorf("certificate: evidence: %w", err)
	}
	var attack, control *Evidence
	hasher := sha256.New()
	for i := range rows {
		r := &rows[i]
		if r.TrafficID == "" {
			continue
		}
		row, _ := json.Marshal([]string{r.TrafficID, r.Quote, r.Note})
		_, _ = hasher.Write(append(row, '\n'))
		if r.Control {
			if control == nil {
				control = r
			}
			continue
		}
		if attack == nil {
			attack = r
		}
	}
	cert := &RetestCertificate{
		FindingID: findingID, Title: f.Title, URL: f.URL,
		Severity: f.Severity, Verdict: f.Verdict, At: at.UTC(),
		OriginalHash: hex.EncodeToString(hasher.Sum(nil)),
		ControlBound: control != nil,
	}
	if attack == nil || strings.TrimSpace(attack.Quote) == "" {
		cert.Result = RetestCannotConfirm
		cert.Reason = "the finding carries no bound exchange+quote - nothing to replay"
		return cert, nil
	}
	quotePresent := func(body []byte) bool { return strings.Contains(string(body), attack.Quote) }
	replay := func(ev *Evidence) (status int, fires bool, rerr error) {
		rec, rawReq, _, err := v.traffic.Get(context.Background(), ev.TrafficID)
		if err != nil {
			return 0, false, fmt.Errorf("original exchange %s is no longer stored", ev.TrafficID)
		}
		respRaw, status, _, err := traffic.ReplayWith(context.Background(), rawReq,
			traffic.ReplayOptions{URL: rec.URL, Insecure: insecure})
		if err != nil {
			return 0, false, fmt.Errorf("replay failed: %v", err)
		}
		return status, quotePresent(respRaw), nil
	}
	_, aFires, aerr := replay(attack)
	cStatus, cFires, cerr := 0, false, error(nil)
	origControlStatus := 0
	if control != nil {
		if rec, _, _, gerr := v.traffic.Get(context.Background(), control.TrafficID); gerr == nil && rec != nil {
			origControlStatus = rec.Status
		}
		cStatus, cFires, cerr = replay(control)
	}
	cert.Replayed = aerr == nil
	switch {
	case aerr != nil:
		cert.Result = RetestCannotConfirm
		cert.Reason = "retest could not run: " + aerr.Error()
	case aFires:
		cert.Result = RetestStillReproducible
		cert.Reason = "the bound exchange still carries the original quote; " +
			controlObservation(control != nil, cerr, cFires, origControlStatus, cStatus)
	case control == nil:
		cert.Result = RetestCannotConfirm
		cert.Reason = "the payload no longer fires but the finding has no benign control - a blocking WAF and a real fix look identical without it"
	case cerr != nil:
		cert.Result = RetestCannotConfirm
		cert.Reason = "the payload no longer fires but the control replay failed: " + cerr.Error()
	case cFires:
		cert.Result = RetestCannotConfirm
		cert.Reason = "the payload no longer fires but the CONTROL now carries the quote - the endpoint changed, not the bug"
	case origControlStatus != 0 && cStatus != origControlStatus:
		cert.Result = RetestCannotConfirm
		cert.Reason = fmt.Sprintf("the payload no longer fires but the control changed status (%d captured vs %d replayed) - a WAF or a broken route, not a fix", origControlStatus, cStatus)
	default:
		cert.Result = RetestFixed
		cert.Reason = "the original payload no longer fires and the benign control still responds clean"
	}
	if insecure {
		cert.Reason += " (TLS certificate verification was disabled)"
	}
	return cert, nil
}

// controlObservation states what the benign control actually did, so a
// still_reproducible certificate never vouches for a control that was
// missing, failed, or answered differently.
func controlObservation(bound bool, err error, fires bool, captured, replayed int) string {
	switch {
	case !bound:
		return "no benign control is bound to this finding"
	case err != nil:
		return "the benign control could not be checked: " + err.Error()
	case fires:
		return "the benign control now carries the quote too"
	case captured != 0 && replayed != captured:
		return fmt.Sprintf("the benign control changed status (%d captured vs %d replayed)", captured, replayed)
	default:
		return "the control stayed clean"
	}
}

// ApplyCertificate moves the finding's lifecycle to the certificate's
// measured outcome. cannot_confirm (and any unknown result) is recorded
// without a status change: only an explicit fixed result closes a finding.
func (v *Verifier) ApplyCertificate(ctx context.Context, cert *RetestCertificate) (RetestOutcome, error) {
	return v.Retest(ctx, cert.FindingID, func(context.Context) (bool, error) {
		switch cert.Result {
		case RetestStillReproducible:
			return true, nil
		case RetestFixed:
			return false, nil
		default:
			return false, fmt.Errorf("retest %s: %s", cert.Result, cert.Reason)
		}
	})
}

// RenderCertificate renders one certificate as operator/client-readable
// markdown.
func RenderCertificate(c RetestCertificate) string {
	var b strings.Builder
	fmt.Fprintf(&b, "## Retest certificate — %s\n\n", c.Title)
	fmt.Fprintf(&b, "- finding: `%s` (verdict %s, severity %s)\n", c.FindingID, c.Verdict, c.Severity)
	if c.URL != "" {
		fmt.Fprintf(&b, "- url: %s\n", c.URL)
	}
	fmt.Fprintf(&b, "- retested: %s\n", c.At.UTC().Format(time.RFC3339))
	fmt.Fprintf(&b, "- result: **%s**\n", c.Result)
	fmt.Fprintf(&b, "- %s\n", c.Reason)
	if c.OriginalHash != "" {
		fmt.Fprintf(&b, "- original evidence chain: `%s`\n", c.OriginalHash)
	}
	fmt.Fprintf(&b, "- replayed: %t, benign control bound: %t\n", c.Replayed, c.ControlBound)
	if c.Signature != "" {
		fmt.Fprintf(&b, "- signature: `%s`\n", c.Signature)
	}
	return b.String()
}

// MarshalCertificates renders the JSON artifact (the machine-readable
// deliverable next to the markdown).
func MarshalCertificates(certs []RetestCertificate) ([]byte, error) {
	return json.MarshalIndent(certs, "", "  ")
}

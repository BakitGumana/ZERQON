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
	"errors"
	"fmt"
	"strings"
	"time"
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
	hasher := sha256.New()
	for i := range rows {
		r := &rows[i]
		if r.TrafficID == "" {
			continue
		}
		row, _ := json.Marshal([]string{r.TrafficID, r.Quote, r.Note})
		_, _ = hasher.Write(append(row, '\n'))
	}
	cert := &RetestCertificate{
		FindingID: findingID, Title: f.Title, URL: f.URL,
		Severity: f.Severity, Verdict: f.Verdict, At: at.UTC(),
		OriginalHash: hex.EncodeToString(hasher.Sum(nil)),
	}
	m, reloggedIn, err := v.measureRetestAuto(context.Background(), findingID, insecure, v.relogin)
	if err != nil {
		return nil, fmt.Errorf("certificate: %w", err)
	}
	cert.Result, cert.Reason = m.Result, m.Reason
	cert.Replayed, cert.ControlBound = m.Replayed, m.ControlBound
	if reloggedIn {
		cert.Reason += " (after a fresh login - the captured session had expired)"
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
			return false, errors.New(cert.Reason)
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

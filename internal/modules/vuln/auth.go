package vuln

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"regexp"
	"strings"

	"github.com/IloveSinigang666/roastmywebsite/internal/core"
)

// Auth analyzes JWTs found in pages and cookies for structural weaknesses.
type Auth struct{}

func (Auth) Name() string       { return "auth" }
func (Auth) MinMode() core.Mode { return core.ModeAggressive }

var jwtRe = regexp.MustCompile(`eyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}`)

var weakSecrets = []string{"secret", "changeme", "jwt_secret", "supersecret", "key", "password", "test", "dev"}

func (Auth) Run(ctx context.Context, mc *core.ModuleContext) error {
	base, err := core.BaseURL(mc.Settings.Target)
	if err != nil {
		return err
	}
	probe, err := mc.FetchScoped(ctx, base)
	if err != nil {
		return nil
	}
	tokens := jwtRe.FindAllString(probe.Body, -1)
	for _, c := range probe.Headers.Values("Set-Cookie") {
		if m := jwtRe.FindString(c); m != "" {
			tokens = append(tokens, m)
		}
	}
	seen := map[string]bool{}
	for _, tok := range tokens {
		if seen[tok] {
			continue
		}
		seen[tok] = true
		if err := analyzeJWT(ctx, mc, base, tok); err != nil {
			return err
		}
	}
	return nil
}

type jwtHeader struct {
	Alg string `json:"alg"`
}

type jwtClaims struct {
	Exp float64 `json:"exp"`
}

func analyzeJWT(ctx context.Context, mc *core.ModuleContext, base, token string) error {
	parts := strings.Split(token, ".")
	if len(parts) != 3 {
		return nil
	}
	var h jwtHeader
	if hb, err := base64.RawURLEncoding.DecodeString(parts[0]); err == nil {
		_ = json.Unmarshal(hb, &h)
	}
	var c jwtClaims
	if cb, err := base64.RawURLEncoding.DecodeString(parts[1]); err == nil {
		_ = json.Unmarshal(cb, &c)
	}

	// alg: none — signature not required at all
	if strings.EqualFold(h.Alg, "none") || h.Alg == "" {
		return emitAuthFinding(mc, base, token, "JWT with alg=none accepted", core.SevCritical, "auth-jwt-none",
			"The server issues/accepts a JWT with no signature (alg none). Anyone can forge tokens.",
			"Reject tokens with alg=none; pin the expected algorithm server-side.")
	}

	// weak HMAC secret
	if strings.EqualFold(h.Alg, "HS256") {
		for _, s := range weakSecrets {
			if verifyHMAC(parts, s) {
				return emitAuthFinding(mc, base, token, "JWT signed with a weak secret", core.SevCritical, "auth-jwt-weak-secret",
					"The JWT signature verifies against a guessable secret ("+s+"). Tokens can be forged.",
					"Use a long random secret (256-bit+) and rotate it.")
			}
		}
	}

	// no expiry
	if c.Exp == 0 {
		return emitAuthFinding(mc, base, token, "JWT without expiry claim", core.SevMedium, "auth-jwt-no-exp",
			"The JWT has no exp claim, so a stolen token is valid forever.",
			"Set a short exp and support revocation.")
	}
	return nil
}

func verifyHMAC(parts []string, secret string) bool {
	mac := hmac.New(sha256.New, []byte(secret))
	mac.Write([]byte(parts[0] + "." + parts[1]))
	want := base64.RawURLEncoding.EncodeToString(mac.Sum(nil))
	return hmac.Equal([]byte(want), []byte(parts[2]))
}

func emitAuthFinding(mc *core.ModuleContext, base, token, title string, sev core.Severity, kind, desc, rem string) error {
	return mc.AddFinding(context.Background(), &core.Candidate{
		Title:         title,
		Severity:      sev,
		Asset:         "/",
		URL:           base,
		Kind:          kind,
		Description:   desc,
		Remediation:   rem,
		Deterministic: true,
		Baseline:      &core.Probe{Status: 200, Body: ""},
		Payload:       &core.Probe{Status: 200, Body: token[:min(len(token), 40)] + "…"},
	})
}

func min(a, b int) int {
	if a < b {
		return a
	}
	return b
}

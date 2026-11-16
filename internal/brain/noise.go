package brain

import (
	"context"
	"fmt"
	"sort"
	"strings"
	"time"

	"github.com/IloveSinigang666/roastmywebsite/internal/core"
	"github.com/IloveSinigang666/roastmywebsite/internal/detection"
)

// profileNoise measures how noisy the target is with a handful of requests
// to the root page: timing distribution, body variance between identical
// fetches, the dynamic values responsible, and the soft-404 behavior.
// Every threshold in the detection pipeline calibrates from this profile
// instead of assuming a quiet, deterministic server. Timing uses a direct
// (non-rate-limited) send when the client offers one, so p50/p95 measure
// the server rather than the token bucket's pacing.
func profileNoise(ctx context.Context, mc *core.ModuleContext, t *core.TargetModel) {
	const samples = 4
	bodies := make([]string, 0, samples)
	timings := make([]float64, 0, samples)
	direct, canDirect := mc.Client.(core.DirectDoer)

	fetch := func() (*core.Probe, error) {
		if canDirect {
			return direct.GetDirect(ctx, t.Target)
		}
		return mc.Client.Get(ctx, t.Target, nil)
	}

	for i := 0; i < samples; i++ {
		if !mc.CanRequest(ctx) {
			break
		}
		t0 := time.Now()
		resp, err := fetch()
		dt := time.Since(t0).Seconds()
		if err != nil {
			t.Noise.ConnectionDrops++
			continue
		}
		timings = append(timings, dt)
		bodies = append(bodies, resp.Body)
		if i == 0 {
			recordCookies(t, resp)
		}
	}
	if len(timings) > 0 {
		sort.Float64s(timings)
		t.Noise.TimingP50 = percentile(timings, 0.5)
		t.Noise.TimingP95 = percentile(timings, 0.95)
		t.Noise.TimingJitter = t.Noise.TimingP95 - t.Noise.TimingP50
	}
	if len(bodies) >= 2 {
		n0, n1 := detection.Normalize(bodies[0]), detection.Normalize(bodies[len(bodies)-1])
		t.Noise.BodyVariance = 1 - detection.Similarity(n0, n1)
		t.Noise.DynamicTokens = dynamicTokens(bodies[0], bodies[len(bodies)-1])
	}

	// soft-404: what does a nonexistent path return? Under a path prefix
	// (e.g. https://host/app/) probe inside it - root-relative soft-404s
	// are the common case.
	softURL := strings.TrimRight(t.Target, "/") + "/rmw-probe-nonexistent-" + fmt.Sprint(time.Now().UnixNano()%100000)
	if mc.CanRequest(ctx) {
		if resp, err := mc.Client.Get(ctx, softURL, nil); err == nil {
			t.Noise.Soft404Status = resp.Status
			if len(bodies) > 0 {
				t.Noise.Soft404Sim = detection.Similarity(detection.Normalize(bodies[0]), detection.Normalize(resp.Body))
			}
		}
	}
	t.Noise.Samples = len(timings) + 1

	reason(mc, "noise", fmt.Sprintf("noise profile: %d samples, p50 %.2fs p95 %.2fs, body variance %.2f, %d dynamic tokens, soft-404 status %d (sim %.2f)",
		t.Noise.Samples, t.Noise.TimingP50, t.Noise.TimingP95, t.Noise.BodyVariance, len(t.Noise.DynamicTokens), t.Noise.Soft404Status, t.Noise.Soft404Sim))
}

// dynamicTokens extracts values that changed between two fetches of the
// same page: timestamps, nonces, CSRF tokens, session ids. The SYMMETRIC
// difference matters — a value in A but not B churned just as much as one
// in B but not A, and both sides must be masked for the semantic diff to
// see through the churn.
func dynamicTokens(a, b string) []string {
	ta, tb := tokenize(a), tokenize(b)
	countsA, countsB := map[string]int{}, map[string]int{}
	for _, t := range ta {
		countsA[t]++
	}
	for _, t := range tb {
		countsB[t]++
	}
	var changed []string
	seen := map[string]bool{}
	add := func(t string) {
		if isDynamic(t) && !seen[t] {
			changed = append(changed, t)
			seen[t] = true
		}
	}
	for t := range countsA {
		if countsB[t] == 0 {
			add(t)
		}
	}
	for t := range countsB {
		if countsA[t] == 0 {
			add(t)
		}
	}
	// cap: normalization cost stays bounded on very noisy pages
	if len(changed) > 24 {
		changed = changed[:24]
	}
	return changed
}

// tokenize splits a body into candidate tokens: words, numbers, and
// punctuation-separated runs. Hex/base64-ish blobs stay whole so nonces
// survive as single tokens.
func tokenize(s string) []string {
	var out []string
	start := -1
	for i := 0; i <= len(s); i++ {
		c := byte(0)
		if i < len(s) {
			c = s[i]
		}
		word := c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || c == '_' || c == '-' || c == '.' || c == '=' || c == '+'
		if word && start < 0 {
			start = i
		} else if !word && start >= 0 {
			if i-start >= 4 {
				out = append(out, s[start:i])
			}
			start = -1
		}
	}
	return out
}

// isDynamic: a value that CHANGED between two fetches of the same page is
// dynamic churn by definition (nonce, timestamp, session marker). The only
// filter is length, to skip punctuation-level noise.
func isDynamic(tok string) bool {
	return len(tok) >= 4
}

func percentile(sorted []float64, p float64) float64 {
	if len(sorted) == 0 {
		return 0
	}
	idx := int(p * float64(len(sorted)-1))
	return sorted[idx]
}

// recordCookies collects session-ish cookie names from Set-Cookie headers.
func recordCookies(t *core.TargetModel, resp *core.Probe) {
	for _, c := range resp.Headers.Values("Set-Cookie") {
		name := c
		if i := strings.Index(c, "="); i > 0 {
			name = c[:i]
		}
		name = strings.TrimSpace(name)
		if name == "" {
			continue
		}
		found := false
		for _, d := range t.Auth.CookieNames {
			if d == name {
				found = true
				break
			}
		}
		if !found {
			t.Auth.CookieNames = append(t.Auth.CookieNames, name)
		}
	}
}

// reason publishes one reasoning step to the bus for the console.
func reason(mc *core.ModuleContext, kind, why string) {
	Reason(mc, kind, why)
}

// Reason publishes one reasoning step from any module (hypothesis, probe,
// belief update, conclusion, suppression). The console's Reasoning screen
// renders these as the module's case file.
func Reason(mc *core.ModuleContext, step, message string) {
	if mc == nil || mc.Bus == nil {
		return
	}
	mc.Bus.Publish(core.Event{
		Kind: core.EventReasoning, Module: mc.Module,
		Message: message,
		Data:    map[string]any{"step": step},
	})
}

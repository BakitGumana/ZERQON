package detection

import (
	"net/http"
	"testing"

	"github.com/IloveSinigang666/roastmywebsite/internal/core"
)

func probe(status int, headers map[string]string, body string) *core.Probe {
	h := http.Header{}
	for k, v := range headers {
		h.Set(k, v)
	}
	return &core.Probe{Status: status, Headers: h, Body: body}
}

func TestDetectWAFCloudflare(t *testing.T) {
	w := DetectWAF(probe(403, map[string]string{"Server": "cloudflare", "Cf-Ray": "abc"}, "Attention Required! | Cloudflare"))
	if w == nil || w.Name != "cloudflare" || !w.Blocked {
		t.Errorf("cloudflare block not detected: %+v", w)
	}
	// cf-ray present but normal 200: WAF present but not blocking
	w = DetectWAF(probe(200, map[string]string{"Cf-Ray": "abc"}, "ok"))
	if w == nil || w.Name != "cloudflare" || w.Blocked {
		t.Errorf("cloudflare passthrough misclassified: %+v", w)
	}
}

func TestDetectWAFNone(t *testing.T) {
	if DetectWAF(probe(200, map[string]string{"Server": "nginx"}, "hello world page")) != nil {
		t.Error("plain nginx response must not be flagged as WAF")
	}
}

func TestDetectWAFAkamai(t *testing.T) {
	w := DetectWAF(probe(403, map[string]string{"Server": "AkamaiGHost"}, "Access Denied. reference #17.x"))
	if w == nil || w.Name != "akamai" || !w.Blocked {
		t.Errorf("akamai block not detected: %+v", w)
	}
}

func TestDetectWAFGeneric403(t *testing.T) {
	w := DetectWAF(probe(403, nil, "forbidden"))
	if w == nil || !w.Blocked {
		t.Errorf("generic 403 should classify as unknown blocked WAF: %+v", w)
	}
}

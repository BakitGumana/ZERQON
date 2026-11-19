package web

// Capture endpoint contract (Session 8b): status/finish/abort behave
// sanely with no active capture; start validates its body. The full
// browser flow opens a real window and is verified manually.

import (
	"net/http"
	"testing"
)

func TestCaptureEndpointsWithoutActiveCapture(t *testing.T) {
	api, _ := wsTestServer(t)

	// status before any capture: "none"
	resp, out := doJSON(t, "GET", api.URL+"/api/auth/capture", nil)
	if resp.StatusCode != 200 {
		t.Fatalf("status: %d", resp.StatusCode)
	}
	if out["status"] != "none" {
		t.Errorf("status %v, want none", out["status"])
	}

	// finish with no capture → 409 (the middleware demands a JSON body on
	// POSTs, so the client sends {} — doJSON covers that)
	resp2, _ := doJSON(t, "POST", api.URL+"/api/auth/capture/finish", map[string]any{})
	if resp2.StatusCode != http.StatusConflict {
		t.Fatalf("finish with none: %d, want 409", resp2.StatusCode)
	}

	// abort with none → idempotent ok
	resp3, _ := doJSON(t, "DELETE", api.URL+"/api/auth/capture", nil)
	if resp3.StatusCode != 200 {
		t.Fatalf("abort with none: %d, want 200", resp3.StatusCode)
	}
}

func TestCaptureStartValidation(t *testing.T) {
	api, _ := wsTestServer(t)
	// empty target → 400 (no browser window is opened)
	resp, _ := doJSON(t, "POST", api.URL+"/api/auth/capture", map[string]string{"target": "", "login_url": ""})
	if resp.StatusCode != http.StatusBadRequest {
		t.Fatalf("empty target: %d, want 400", resp.StatusCode)
	}
}

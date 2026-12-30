package poc

// P3 tests: the PoC compiler renders runnable artifacts from the finding's
// bound exchange, and auto-minimize strips the request to the fewest bytes
// that still fire - each candidate re-fired through the callback.

import (
	"strings"
	"testing"
)

func sampleRequest(t *testing.T) *Request {
	t.Helper()
	req, err := ParseRequest([]byte("POST /api/v2/users/search HTTP/1.1\r\n" +
		"Host: app.example.test\r\n" +
		"Authorization: Bearer eyJhbGciOiJIUzI1NiJ9.e30.sig\r\n" +
		"Content-Type: application/json\r\n" +
		"X-Debug: 1\r\n" +
		"User-Agent: Mozilla/5.0\r\n" +
		"Content-Length: 27\r\n\r\n" +
		`{"id":"1' OR 1=1 -- -"}`))
	if err != nil {
		t.Fatal(err)
	}
	return req
}

func TestCompileRendersEveryArtifact(t *testing.T) {
	req := sampleRequest(t)
	artifacts := Compile(req)
	kinds := map[string]string{}
	for _, a := range artifacts {
		kinds[a.Kind] = a.Content
	}
	for _, kind := range []string{"curl", "http", "python", "nuclei"} {
		if _, ok := kinds[kind]; !ok {
			t.Fatalf("artifact %s missing: %v", kind, kinds)
		}
	}
	// curl: method, URL, wire headers, body.
	if !strings.Contains(kinds["curl"], "-X POST") ||
		!strings.Contains(kinds["curl"], "app.example.test/api/v2/users/search") ||
		!strings.Contains(kinds["curl"], "Authorization: Bearer") ||
		!strings.Contains(kinds["curl"], "--data-raw") {
		t.Fatalf("curl artifact wrong:\n%s", kinds["curl"])
	}
	// python: raw-socket, byte-level payload.
	if !strings.Contains(kinds["python"], "socket.create_connection") ||
		!strings.Contains(kinds["python"], "OR 1=1") {
		t.Fatalf("python artifact wrong:\n%s", kinds["python"])
	}
	// nuclei: raw request template with the host marker.
	if !strings.Contains(kinds["nuclei"], "@host:") || !strings.Contains(kinds["nuclei"], "/api/v2/users/search") {
		t.Fatalf("nuclei artifact wrong:\n%s", kinds["nuclei"])
	}
}

func TestMinimizeDropsWhatDoesNotMatter(t *testing.T) {
	req := sampleRequest(t)
	// The fire function: only the Authorization header and a body
	// containing the injection matter - everything else is droppable.
	fire := func(raw []byte) (bool, error) {
		s := string(raw)
		return strings.Contains(s, "Bearer eyJ") && strings.Contains(s, "OR 1=1"), nil
	}
	m, err := Minimize(req, fire)
	if err != nil {
		t.Fatal(err)
	}
	if m.RemovedBytes <= 0 {
		t.Fatalf("minimize removed nothing: %d bytes", m.RemovedBytes)
	}
	min := string(m.Minimized)
	// The essential parts survive.
	if !strings.Contains(min, "Authorization: Bearer eyJ") {
		t.Fatal("the load-bearing header was dropped")
	}
	if !strings.Contains(min, "OR 1=1") {
		t.Fatal("the payload was cut")
	}
	// The droppables are gone.
	for _, gone := range []string{"X-Debug", "User-Agent", "Content-Type"} {
		if strings.Contains(min, gone) {
			t.Fatalf("%s should have been minimized away:\n%s", gone, min)
		}
	}
	if len(m.DroppedHeaders) == 0 {
		t.Fatal("dropped headers not reported")
	}
	// The compiled artifacts reflect the MINIMIZED request.
	for _, a := range m.Artifacts {
		if strings.Contains(a.Content, "X-Debug") {
			t.Fatalf("artifacts still carry the minimized-away header: %s", a.Kind)
		}
	}
}

func TestMinimizeRefusesNonFiringOriginal(t *testing.T) {
	_, err := Minimize(sampleRequest(t), func([]byte) (bool, error) { return false, nil })
	if err == nil || !strings.Contains(err.Error(), "does not fire") {
		t.Fatalf("a non-firing original must refuse: %v", err)
	}
}

func TestMinimizeKeepsLoadBearingBody(t *testing.T) {
	// The body halving stops when the payload breaks: the fire function
	// only matches with the FULL injection string.
	req := sampleRequest(t)
	fire := func(raw []byte) (bool, error) {
		s := string(raw)
		return strings.Contains(s, "Bearer eyJ") && strings.Contains(s, `"id":"1' OR 1=1 -- -"`), nil
	}
	m, err := Minimize(req, fire)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(m.Minimized), `OR 1=1 -- -`) {
		t.Fatalf("body halving cut the load-bearing payload:\n%s", m.Minimized)
	}
}

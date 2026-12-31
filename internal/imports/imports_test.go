package imports

// P6 import tests: pasted curl commands parse into wire-form requests
// (devtools shape: quoted args, -H headers, --data-raw bodies, implicit
// POST), and OpenAPI documents yield the method+path surface.

import (
	"strings"
	"testing"
)

func TestParseCurlDevtoolsShape(t *testing.T) {
	line := `curl 'https://app.example.com/api/v2/users/search' ` +
		`-H 'Authorization: Bearer eyJhbGciOiJIUzI1NiJ9.e30.sig' ` +
		`-H 'Content-Type: application/json' ` +
		`-H 'User-Agent: Mozilla/5.0 (Windows NT 10.0; Win64; x64)' ` +
		`--data-raw '{"id":"1","role":"admin"}' ` +
		`--insecure`
	req, err := ParseCurl(line)
	if err != nil {
		t.Fatal(err)
	}
	if req.Method != "POST" {
		t.Fatalf("--data-raw without -X implies POST, got %s", req.Method)
	}
	if req.URL != "https://app.example.com/api/v2/users/search" {
		t.Fatalf("url: %s", req.URL)
	}
	if req.Headers["Authorization"] != "Bearer eyJhbGciOiJIUzI1NiJ9.e30.sig" {
		t.Fatalf("auth header: %v", req.Headers)
	}
	// The quoted body with spaces survived as ONE argument.
	if !strings.Contains(req.Body, `"role":"admin"`) {
		t.Fatalf("body: %s", req.Body)
	}
	// Wire form: method + target + headers + body + content length.
	s := string(req.Raw)
	for _, want := range []string{"POST /api/v2/users/search", "Authorization: Bearer", "Content-Length:"} {
		if !strings.Contains(s, want) {
			t.Fatalf("wire form missing %q:\n%s", want, s)
		}
	}
}

func TestParseCurlExplicitGet(t *testing.T) {
	line := `curl -X GET 'https://api.example.com/v1/items?id=3' -H 'Accept: application/json'`
	req, err := ParseCurl(line)
	if err != nil {
		t.Fatal(err)
	}
	if req.Method != "GET" || req.Body != "" {
		t.Fatalf("method=%s body=%q", req.Method, req.Body)
	}
	if !strings.Contains(string(req.Raw), "GET /v1/items?id=3") {
		t.Fatalf("wire: %s", req.Raw)
	}
}

func TestParseCurlRefusesNonCurl(t *testing.T) {
	if _, err := ParseCurl("wget https://x"); err == nil {
		t.Fatal("a non-curl command must be refused")
	}
	if _, err := ParseCurl(`curl --no-url-arg`); err == nil {
		t.Fatal("a curl without a url must be refused")
	}
}

const openAPIDoc = `{
  "openapi": "3.0.1",
  "servers": [{"url": "https://api.example.com/v2"}],
  "paths": {
    "/users": {
      "get": {"summary": "List users"},
      "post": {"summary": "Create a user"}
    },
    "/users/{id}": {
      "get": {"summary": "Fetch one user"},
      "delete": {"summary": "Delete a user"}
    }
  }
}`

func TestParseOpenAPIEndpoints(t *testing.T) {
	eps, err := ParseOpenAPI([]byte(openAPIDoc))
	if err != nil {
		t.Fatal(err)
	}
	if len(eps) != 4 {
		t.Fatalf("endpoints = %d, want 4", len(eps))
	}
	found := map[string]bool{}
	for _, ep := range eps {
		found[ep.Method+" "+ep.Path] = true
		if ep.Base != "https://api.example.com/v2" {
			t.Fatalf("base not carried: %+v", ep)
		}
	}
	for _, want := range []string{"GET /users", "POST /users", "GET /users/{id}", "DELETE /users/{id}"} {
		if !found[want] {
			t.Fatalf("endpoint %s missing: %v", want, found)
		}
	}
}

func TestParseOpenAPIRefusesEmpty(t *testing.T) {
	if _, err := ParseOpenAPI([]byte(`{"openapi":"3.0.1","paths":{}}`)); err == nil {
		t.Fatal("an operation-less document must be refused")
	}
	if _, err := ParseOpenAPI([]byte(`not json`)); err == nil {
		t.Fatal("non-JSON must be refused")
	}
}

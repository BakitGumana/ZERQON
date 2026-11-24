package core

// v4 B1 (H-11/H-25 substrate): surfaces, injection, and the one-mutation
// invariant that makes the differential primitive sound.

import (
	"strings"
	"testing"
)

func sampleRequest() *SurfaceRequest {
	return &SurfaceRequest{
		Method:   "POST",
		URL:      "http://x.test/api/orders?user=7&sort=desc",
		FormBody: "",
		JSONBody: `{"item_id": 42, "qty": 1, "note": "hello"}`,
		Headers:  map[string]string{"Cookie": "sid=abc; theme=dark", "X-Client": "web"},
	}
}

func TestExtractSurfaces(t *testing.T) {
	req := sampleRequest()
	got := ExtractSurfaces(req)
	want := map[Surface]bool{SurfaceQuery: true, SurfaceJSONBody: true, SurfacePathSegment: true, SurfaceCookie: true, SurfaceHeader: true}
	if len(got) != len(want) {
		t.Fatalf("surfaces = %v, want %v", got, want)
	}
	for _, s := range got {
		if !want[s] {
			t.Fatalf("unexpected surface %s in %v", s, got)
		}
	}
	// empty request offers nothing
	if got := ExtractSurfaces(&SurfaceRequest{Method: "GET", URL: "http://x.test/"}); len(got) != 0 {
		t.Fatalf("bare GET should expose no surfaces, got %v", got)
	}
}

func TestSurfaceKeysDeterministic(t *testing.T) {
	req := sampleRequest()
	qk := SurfaceKeys(req, SurfaceQuery)
	if len(qk) != 2 || qk[0] != "sort" || qk[1] != "user" {
		t.Fatalf("query keys = %v, want sorted [sort user]", qk)
	}
	jk := SurfaceKeys(req, SurfaceJSONBody)
	if len(jk) != 3 || jk[0] != "item_id" || jk[1] != "note" || jk[2] != "qty" {
		t.Fatalf("json keys = %v, want sorted", jk)
	}
	ck := SurfaceKeys(req, SurfaceCookie)
	if len(ck) != 2 || ck[0] != "sid" || ck[1] != "theme" {
		t.Fatalf("cookie keys = %v, want [sid theme]", ck)
	}
	// structural/credential headers are not mutation slots
	hk := SurfaceKeys(req, SurfaceHeader)
	for _, k := range hk {
		if strings.EqualFold(k, "cookie") || strings.EqualFold(k, "host") {
			t.Fatalf("credential/structural header %s must not be a slot", k)
		}
	}
}

func TestInjectQuerySingleSurface(t *testing.T) {
	base := sampleRequest()
	inj := Inject(base, Mutation{Surface: SurfaceQuery, Key: "user", Value: "1 OR 1=1"})
	if err := AssertSingleSurfaceDiff(base, inj); err != nil {
		t.Fatalf("query mutation broke the invariant: %v", err)
	}
	if !strings.Contains(inj.URL, "user=") || strings.Contains(inj.FormBody, "user=") {
		t.Fatalf("only the query surface may change: %+v", inj)
	}
	if inj.JSONBody != base.JSONBody {
		t.Fatal("json body must be byte-identical")
	}
}

func TestInjectJSONPreservesOtherValues(t *testing.T) {
	base := sampleRequest()
	// a plain string payload stays a JSON string
	inj := Inject(base, Mutation{Surface: SurfaceJSONBody, Key: "qty", Value: "999'"})
	if err := AssertSingleSurfaceDiff(base, inj); err != nil {
		t.Fatalf("json mutation broke the invariant: %v", err)
	}
	if !strings.Contains(inj.JSONBody, `"item_id":42`) || !strings.Contains(inj.JSONBody, `"note":"hello"`) {
		t.Fatalf("unrelated json values must be preserved: %s", inj.JSONBody)
	}
	if !strings.Contains(inj.JSONBody, `"qty":"999'"`) {
		t.Fatalf("mutated value missing: %s", inj.JSONBody)
	}
	// a raw numeric payload rides as a number
	inj2 := Inject(base, Mutation{Surface: SurfaceJSONBody, Key: "qty", Value: "999"})
	if err := AssertSingleSurfaceDiff(base, inj2); err != nil {
		t.Fatalf("json number mutation broke the invariant: %v", err)
	}
	if !strings.Contains(inj2.JSONBody, `"qty":999}`) {
		t.Fatalf("numeric mutation missing: %s", inj2.JSONBody)
	}
}

func TestInjectCookieAndHeader(t *testing.T) {
	base := sampleRequest()
	inj := Inject(base, Mutation{Surface: SurfaceCookie, Key: "sid", Value: "zqprobe"})
	if err := AssertSingleSurfaceDiff(base, inj); err != nil {
		t.Fatalf("cookie mutation broke the invariant: %v", err)
	}
	if !strings.Contains(inj.Headers["Cookie"], "sid=zqprobe") || !strings.Contains(inj.Headers["Cookie"], "theme=dark") {
		t.Fatalf("other cookies must survive: %s", inj.Headers["Cookie"])
	}
	inj2 := Inject(base, Mutation{Surface: SurfaceHeader, Key: "X-Forwarded-Host", Value: "attacker.test"})
	if err := AssertSingleSurfaceDiff(base, inj2); err != nil {
		t.Fatalf("header mutation broke the invariant: %v", err)
	}
}

func TestInjectPathSegment(t *testing.T) {
	base := &SurfaceRequest{Method: "GET", URL: "http://x.test/api/v1/users/42"}
	inj := Inject(base, Mutation{Surface: SurfacePathSegment, Key: "3", Value: "43"})
	if err := AssertSingleSurfaceDiff(base, inj); err != nil {
		t.Fatalf("path mutation broke the invariant: %v", err)
	}
	if !strings.Contains(inj.URL, "/users/43") {
		t.Fatalf("segment not replaced: %s", inj.URL)
	}
}

func TestInjectDoesNotMutateSource(t *testing.T) {
	base := sampleRequest()
	before := base.URL + "|" + base.JSONBody + "|" + base.Headers["Cookie"]
	_ = Inject(base, Mutation{Surface: SurfaceQuery, Key: "user", Value: "9"})
	after := base.URL + "|" + base.JSONBody + "|" + base.Headers["Cookie"]
	if before != after {
		t.Fatal("Inject must not modify the source request")
	}
}

func TestAssertSingleSurfaceDiffCatchesViolations(t *testing.T) {
	base := sampleRequest()
	bad := Inject(base, Mutation{Surface: SurfaceQuery, Key: "user", Value: "9"})
	bad.JSONBody = `{"tampered": true}` // second surface touched
	if err := AssertSingleSurfaceDiff(base, bad); err == nil {
		t.Fatal("two-surface mutation must be flagged")
	}
	same := &SurfaceRequest{Method: base.Method, URL: base.URL, JSONBody: base.JSONBody, Headers: copyHeaders(base.Headers)}
	if err := AssertSingleSurfaceDiff(base, same); err != nil {
		t.Fatalf("identical request must pass: %v", err)
	}
}

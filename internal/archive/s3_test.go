package archive

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

// s3Capture records one request the way the assertions want it.
type s3Capture struct {
	method string
	host   string // the Host header (what SigV4 signed)
	path   string // r.URL.Path (already unescaped by net/http)
	header http.Header
	body   []byte
}

// s3Server answers every request with the given status/body and hands back
// the capture of the last request.
func s3Server(t *testing.T, status int, respond string) (*httptest.Server, *s3Capture) {
	t.Helper()
	rec := &s3Capture{}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		rec.method = r.Method
		rec.host = r.Host
		rec.path = r.URL.Path
		rec.header = r.Header.Clone()
		rec.body = body
		w.WriteHeader(status)
		io.WriteString(w, respond)
	}))
	t.Cleanup(srv.Close)
	return srv, rec
}

func TestS3PutSignsAndUploads(t *testing.T) {
	const payload = "zerqon archive bytes \x00\x01 binary ok"

	cases := []struct {
		name      string
		pathStyle bool
		wantHost  string // expected Host header prefix ("" = must be bare endpoint)
		wantPath  string // exact r.URL.Path the server sees
	}{
		{
			name:      "path-style",
			pathStyle: true,
			wantPath:  "/zerqon-archives/tasks/2026-01-02.zip",
		},
		{
			name:      "virtual-host",
			pathStyle: false,
			wantHost:  "zerqon-archives.",
			wantPath:  "/tasks/2026-01-02.zip", // the bucket moved into the host
		},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			srv, rec := s3Server(t, http.StatusOK, "")
			d := NewS3Destination(srv.URL, "zerqon-archives", "us-east-1",
				"AKIDEXAMPLE", "wJalrXUtnFEMI", "tasks", c.pathStyle)
			if err := d.Put(context.Background(), "2026-01-02.zip", strings.NewReader(payload)); err != nil {
				t.Fatalf("Put: %v", err)
			}

			if rec.method != http.MethodPut {
				t.Errorf("method = %q, want PUT", rec.method)
			}
			if c.wantHost != "" && !strings.HasPrefix(rec.host, c.wantHost) {
				t.Errorf("Host header = %q, want prefix %q", rec.host, c.wantHost)
			}
			if c.wantHost == "" && strings.Contains(rec.host, "zerqon-archives.") {
				t.Errorf("path-style leaked the bucket into the Host header: %q", rec.host)
			}
			if rec.path != c.wantPath {
				t.Errorf("path = %q, want %q", rec.path, c.wantPath)
			}
			if string(rec.body) != payload {
				t.Errorf("body arrived as %q, want %q", rec.body, payload)
			}

			amzDate := rec.header.Get("X-Amz-Date")
			if _, err := time.Parse("20060102T150405Z", amzDate); err != nil {
				t.Errorf("x-amz-date %q does not parse as 20060102T150405Z: %v", amzDate, err)
			}

			auth := rec.header.Get("Authorization")
			if !strings.HasPrefix(auth, "AWS4-HMAC-SHA256 Credential=AKIDEXAMPLE/") {
				t.Errorf("Authorization = %q, want AWS4-HMAC-SHA256 Credential= prefix", auth)
			}
			if !strings.Contains(auth, "/s3/aws4_request") {
				t.Errorf("Authorization scope missing /s3/aws4_request: %q", auth)
			}
			signed := signedHeadersOf(t, auth)
			for _, want := range []string{"host", "x-amz-content-sha256", "x-amz-date"} {
				if !strings.Contains(signed, want) {
					t.Errorf("SignedHeaders = %q, missing %q", signed, want)
				}
			}

			sum := sha256.Sum256(rec.body)
			if got := rec.header.Get("X-Amz-Content-Sha256"); got != hex.EncodeToString(sum[:]) {
				t.Errorf("x-amz-content-sha256 = %q, want hash of the %d-byte body", got, len(rec.body))
			}
		})
	}
}

// signedHeadersOf extracts the SignedHeaders value from an Authorization header.
func signedHeadersOf(t *testing.T, auth string) string {
	t.Helper()
	return authPart(t, auth, "SignedHeaders=")
}

// signatureOf extracts the Signature value from an Authorization header.
func signatureOf(t *testing.T, auth string) string {
	t.Helper()
	return authPart(t, auth, "Signature=")
}

func authPart(t *testing.T, auth, prefix string) string {
	t.Helper()
	for _, part := range strings.Split(auth, ",") {
		part = strings.TrimSpace(part)
		if after, ok := strings.CutPrefix(part, prefix); ok {
			return after
		}
	}
	t.Fatalf("no %s in %q", prefix, auth)
	return ""
}

func TestS3PutSignatureIsDeterministic(t *testing.T) {
	// Pin the clock: same inputs must yield the identical signature byte for
	// byte (SigV4 folds the timestamp in, so a moving clock moves it too).
	restore := s3Now
	s3Now = func() time.Time { return time.Date(2026, 3, 14, 15, 9, 26, 0, time.UTC) }
	t.Cleanup(func() { s3Now = restore })

	// One server for the whole test: the host header is part of the signed
	// canonical request, so a fresh server per call (new port) would change
	// the signature for reasons the test does not mean to probe.
	srv, rec := s3Server(t, http.StatusOK, "")
	sign := func(name string, mod func(*S3Destination)) string {
		t.Helper()
		d := NewS3Destination(srv.URL, "bucket", "us-east-1", "AKID", "secret", "p", true)
		if mod != nil {
			mod(d)
		}
		if err := d.Put(context.Background(), name, strings.NewReader("x")); err != nil {
			t.Fatalf("Put: %v", err)
		}
		return signatureOf(t, rec.header.Get("Authorization"))
	}

	base := sign("a.zip", nil)
	if again := sign("a.zip", nil); again != base {
		t.Errorf("same inputs produced signatures %q and %q", base, again)
	}
	for name, mod := range map[string]func(*S3Destination){
		"region": func(d *S3Destination) { d.Region = "eu-west-1" },
		"bucket": func(d *S3Destination) { d.Bucket = "other" },
		"secret": func(d *S3Destination) { d.SecretAccessKey = "other-secret" },
		"prefix": func(d *S3Destination) { d.Prefix = "q" },
		"mode":   func(d *S3Destination) { d.UsePathStyle = !d.UsePathStyle },
	} {
		if got := sign("a.zip", mod); got == base {
			t.Errorf("changing %s did not change the signature", name)
		}
	}
	if got := sign("b.zip", nil); got == base {
		t.Error("changing the object key did not change the signature")
	}
}

func TestS3GetObject(t *testing.T) {
	const want = "archive-zip-bytes"
	srv, _ := s3Server(t, http.StatusOK, want)
	d := NewS3Destination(srv.URL, "bucket", "us-east-1", "AKID", "secret", "p", false)
	rc, err := d.GetObject(context.Background(), "a.zip")
	if err != nil {
		t.Fatalf("GetObject: %v", err)
	}
	got, err := io.ReadAll(rc)
	rc.Close()
	if err != nil {
		t.Fatalf("read: %v", err)
	}
	if string(got) != want {
		t.Errorf("GetObject returned %q, want %q", got, want)
	}

	srv404, _ := s3Server(t, http.StatusNotFound, "<Error><Code>NoSuchKey</Code></Error>")
	d404 := NewS3Destination(srv404.URL, "bucket", "us-east-1", "AKID", "secret", "p", false)
	if _, err := d404.GetObject(context.Background(), "gone.zip"); err == nil {
		t.Fatal("GetObject on 404 returned no error")
	} else if !strings.Contains(err.Error(), "404") {
		t.Errorf("404 error does not mention the status: %v", err)
	}
}

func TestS3PutErrorSurfacesBody(t *testing.T) {
	srv, _ := s3Server(t, http.StatusInternalServerError,
		`<?xml version="1.0"?><Error><Code>InternalError</Code><Message>we encountered an internal error</Message></Error>`)
	d := NewS3Destination(srv.URL, "bucket", "us-east-1", "AKID", "secret", "p", true)
	err := d.Put(context.Background(), "a.zip", strings.NewReader("x"))
	if err == nil {
		t.Fatal("Put against a 500 returned no error")
	}
	msg := err.Error()
	if !strings.Contains(msg, "500") {
		t.Errorf("error does not mention the status: %s", msg)
	}
	if !strings.Contains(msg, "InternalError") {
		t.Errorf("error does not carry a body snippet: %s", msg)
	}
}

func TestDestinationForS3Wiring(t *testing.T) {
	// Missing env: the honest refusal names the env vars.
	d := DestinationFor("s3://bucket/prefix")
	if _, ok := d.(s3Refused); !ok {
		t.Fatalf("s3 URI without env must refuse, got %T", d)
	}

	// With env: the destination carries bucket and prefix from the URI.
	t.Setenv("ZERQON_S3_ENDPOINT", "https://account.r2.cloudflarestorage.com")
	t.Setenv("ZERQON_S3_ACCESS_KEY_ID", "AKID")
	t.Setenv("ZERQON_S3_SECRET_ACCESS_KEY", "secret")
	d = DestinationFor("s3://mybucket/sub/dir")
	s3, ok := d.(*S3Destination)
	if !ok {
		t.Fatalf("s3 URI with env must build the destination, got %T", d)
	}
	if s3.Bucket != "mybucket" || s3.Prefix != "sub/dir" {
		t.Fatalf("bucket/prefix not carried from the URI: %+v", s3)
	}
	if s3.UsePathStyle {
		t.Fatal("path style must default off")
	}

	// MinIO-style: path style opt-in via env.
	t.Setenv("ZERQON_S3_USE_PATH_STYLE", "1")
	s3, _ = DestinationFor("s3://bucket").(*S3Destination)
	if s3 == nil || !s3.UsePathStyle || s3.Prefix != "" {
		t.Fatalf("path-style wiring wrong: %+v", s3)
	}
}

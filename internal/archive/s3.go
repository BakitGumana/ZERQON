package archive

// S3-compatible destination, hand-rolled SigV4, no SDK. The archive
// deliberately does not bundle aws-sdk-go (see DestinationFor), but the
// cold-storage seam still wants an object store. SigV4 for PutObject/GetObject
// is small: one canonical request, one HMAC chain — implementing it here works
// against AWS S3, Cloudflare R2 and MinIO with zero new dependencies.

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"sort"
	"strings"
	"time"
)

// s3Now is the clock seam — tests pin it so signatures are deterministic.
var s3Now = time.Now

// emptyPayloadSHA256 is the hex sha256 of a zero-length body; SigV4 wants it
// for GETs and any request that carries no payload.
const emptyPayloadSHA256 = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"

// S3Destination stores archives in one S3 bucket. Works with AWS S3 (virtual-
// host addressing), Cloudflare R2 (virtual-host against its per-account
// endpoint) and MinIO (path-style). Construct with NewS3Destination.
type S3Destination struct {
	// Endpoint is the API host, e.g. https://account.r2.cloudflarestorage.com
	// or http://localhost:9000 for MinIO. Empty means AWS S3 proper.
	Endpoint string
	// Bucket to PUT into.
	Bucket string
	// Region signs the credential scope. Empty behaves as "us-east-1" (the
	// SigV4 default that R2 and MinIO also accept).
	Region string
	// AccessKeyID / SecretAccessKey are the SigV4 credentials (R2 and MinIO
	// both mint S3-shaped ones).
	AccessKeyID     string
	SecretAccessKey string
	// Prefix is joined in front of every object key, so several archives can
	// share a bucket. Empty prefix = keys land at the bucket root.
	Prefix string
	// UsePathStyle forces http://endpoint/bucket/key addressing (MinIO and
	// some on-prem gateways need it); false uses bucket.endpoint virtual-host
	// addressing. Path-style is also the only mode that works when the
	// endpoint is an IP address.
	UsePathStyle bool
}

// NewS3Destination normalizes the endpoint (adds a scheme when missing, trims
// the trailing slash) so signing always sees a clean host.
func NewS3Destination(endpoint, bucket, region, accessKeyID, secretAccessKey, prefix string, usePathStyle bool) *S3Destination {
	endpoint = strings.TrimSpace(endpoint)
	if endpoint == "" {
		endpoint = "s3.amazonaws.com" // AWS proper: virtual-host off the global endpoint
	}
	if !strings.Contains(endpoint, "://") {
		endpoint = "https://" + endpoint
	}
	endpoint = strings.TrimRight(endpoint, "/")
	if region == "" {
		region = "us-east-1"
	}
	return &S3Destination{
		Endpoint:        endpoint,
		Bucket:          bucket,
		Region:          region,
		AccessKeyID:     accessKeyID,
		SecretAccessKey: secretAccessKey,
		Prefix:          strings.Trim(prefix, "/"),
		UsePathStyle:    usePathStyle,
	}
}

// s3MaxObjectBytes documents the practical ceiling: Put buffers the whole body
// in memory because SigV4 needs the payload hash up front. Archives are
// capped well under this (one task, a few hundred MB), so buffering is
// acceptable; anything bigger needs streaming SigV4 (chunked signing), which
// this client deliberately does not do.
const s3MaxObjectBytes = 1 << 30

// Put uploads r as object prefix/name. The body is read fully first — SigV4
// signs the payload hash, and a retryable streaming upload would need the
// chunked variant of the algorithm.
func (d *S3Destination) Put(ctx context.Context, name string, r io.Reader) error {
	body, err := io.ReadAll(io.LimitReader(r, s3MaxObjectBytes+1))
	if err != nil {
		return fmt.Errorf("archive: s3: read body: %w", err)
	}
	if len(body) > s3MaxObjectBytes {
		return fmt.Errorf("archive: s3: object exceeds the %d MiB cap (streaming SigV4 not implemented)", s3MaxObjectBytes>>20)
	}
	return d.do(ctx, http.MethodPut, name, body)
}

// GetObject fetches what Put wrote, so a restore path can read the archive
// back. The caller closes the reader.
func (d *S3Destination) GetObject(ctx context.Context, name string) (io.ReadCloser, error) {
	req, err := d.signedRequest(ctx, http.MethodGet, name, nil)
	if err != nil {
		return nil, err
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		return nil, fmt.Errorf("archive: s3: get %s: %w", d.key(name), err)
	}
	if resp.StatusCode < 200 || resp.StatusCode > 299 {
		defer func() { _ = resp.Body.Close() }()
		return nil, d.statusError("get", resp)
	}
	return resp.Body, nil
}

// do runs one signed request with a fully-buffered body.
func (d *S3Destination) do(ctx context.Context, method, name string, body []byte) error {
	req, err := d.signedRequest(ctx, method, name, body)
	if err != nil {
		return err
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		return fmt.Errorf("archive: s3: %s %s: %w", strings.ToLower(method), d.key(name), err)
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode < 200 || resp.StatusCode > 299 {
		return d.statusError(strings.ToLower(method), resp)
	}
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 1<<16)) // reuse the connection
	return nil
}

// statusError turns a non-2xx response into an error carrying the status and
// a short body snippet (S3 error XML names the actual failure, e.g.
// SignatureDoesNotMatch vs NoSuchBucket — without it every failure looks alike).
func (d *S3Destination) statusError(verb string, resp *http.Response) error {
	snippet, _ := io.ReadAll(io.LimitReader(resp.Body, 512))
	return fmt.Errorf("archive: s3: %s %s: HTTP %d: %s",
		verb, d.bucketPath(), resp.StatusCode, truncateStr(strings.TrimSpace(string(snippet)), 200))
}

// signedRequest builds the request for key prefix/name with SigV4 headers
// attached. body may be nil (GET).
func (d *S3Destination) signedRequest(ctx context.Context, method, name string, body []byte) (*http.Request, error) {
	payloadHash := emptyPayloadSHA256
	if body != nil {
		sum := sha256.Sum256(body)
		payloadHash = hex.EncodeToString(sum[:])
	}

	host, rawPath := d.hostAndPath(name)
	var rdr io.Reader
	if body != nil {
		rdr = bytes.NewReader(body)
	}
	req, err := http.NewRequestWithContext(ctx, method, d.Endpoint+rawPath, rdr)
	if err != nil {
		return nil, fmt.Errorf("archive: s3: build request: %w", err)
	}
	req.Host = host // the signed host, not necessarily the URL host

	amzDate := s3Now().UTC().Format("20060102T150405Z")
	req.Header.Set("x-amz-date", amzDate)
	req.Header.Set("x-amz-content-sha256", payloadHash)

	// Canonical headers are exactly the ones we sign, sorted by lowercase
	// name, values trimmed (SigV4 folds nothing else here — host,
	// content hash and date are all S3 requires for these verbs).
	canonical := map[string]string{
		"host":                 host,
		"x-amz-content-sha256": payloadHash,
		"x-amz-date":           amzDate,
	}
	names := make([]string, 0, len(canonical))
	for k := range canonical {
		names = append(names, k)
	}
	sort.Strings(names)

	var hdrLines, signedList strings.Builder
	for i, k := range names {
		if i > 0 {
			signedList.WriteString(";")
		}
		signedList.WriteString(k)
		hdrLines.WriteString(k)
		hdrLines.WriteString(":")
		hdrLines.WriteString(strings.TrimSpace(canonical[k]))
		hdrLines.WriteString("\n")
	}

	canonicalURI := s3URIEscape(rawPath)
	canonicalRequest := strings.Join([]string{
		method,
		canonicalURI,
		"", // canonical query: PutObject/GetObject carry none
		hdrLines.String(),
		signedList.String(),
		payloadHash,
	}, "\n")
	crSum := sha256.Sum256([]byte(canonicalRequest))

	date := amzDate[:8]
	scope := date + "/" + d.Region + "/s3/aws4_request"
	stringToSign := strings.Join([]string{
		"AWS4-HMAC-SHA256",
		amzDate,
		scope,
		hex.EncodeToString(crSum[:]),
	}, "\n")

	key := hmacSHA256([]byte("AWS4"+d.SecretAccessKey), []byte(date))
	key = hmacSHA256(key, []byte(d.Region))
	key = hmacSHA256(key, []byte("s3"))
	key = hmacSHA256(key, []byte("aws4_request"))
	sig := hex.EncodeToString(hmacSHA256(key, []byte(stringToSign)))

	req.Header.Set("Authorization", fmt.Sprintf(
		"AWS4-HMAC-SHA256 Credential=%s/%s, SignedHeaders=%s, Signature=%s",
		d.AccessKeyID, scope, signedList.String(), sig))
	return req, nil
}

// hostAndPath splits the addressing modes: virtual-host puts the bucket in
// the hostname (bucket.endpoint), path-style keeps it as the first path
// segment — the canonical URI must match what the server reconstructs, or the
// signature check fails on one mode and not the other.
func (d *S3Destination) hostAndPath(name string) (host, rawPath string) {
	u, err := url.Parse(d.Endpoint)
	if err != nil {
		// NewS3Destination guarantees a parseable endpoint; fall back to the
		// raw string rather than failing the upload over cosmetics.
		u = &url.URL{Host: strings.TrimPrefix(d.Endpoint, "https://")}
	}
	key := strings.TrimPrefix(name, "/")
	if d.UsePathStyle {
		return u.Host, "/" + d.Bucket + "/" + d.prefixJoined(key)
	}
	return d.Bucket + "." + u.Host, "/" + d.prefixJoined(key)
}

// prefixJoined joins the prefix and object name with exactly one slash
// (empty prefix must not yield a leading or doubled slash).
func (d *S3Destination) prefixJoined(name string) string {
	if d.Prefix == "" {
		return name
	}
	return d.Prefix + "/" + name
}

// key reports the object key (prefix/name) for error messages.
func (d *S3Destination) key(name string) string {
	return d.prefixJoined(strings.TrimPrefix(name, "/"))
}

// bucketPath reports bucket/key for error messages.
func (d *S3Destination) bucketPath() string {
	return d.Bucket + "/" + d.Prefix
}

// s3URIEscape percent-encodes a canonical URI path per SigV4: everything
// except unreserved chars and "/" is encoded, and "/" survives as a
// separator (AWS wraps net/url's shouldEscape for exactly this).
func s3URIEscape(path string) string {
	var b strings.Builder
	for _, seg := range strings.Split(path, "/") {
		if b.Len() > 0 {
			b.WriteByte('/')
		}
		b.WriteString(s3SegmentEscape(seg))
	}
	return b.String()
}

// s3SegmentEscape encodes one path segment; url.PathEscape is too lax for
// SigV4 (it leaves '+', '=' and ':' unescaped, which S3 then hashes
// differently on its side).
func s3SegmentEscape(s string) string {
	const unreserved = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-._~"
	var b strings.Builder
	for i := 0; i < len(s); i++ {
		c := s[i]
		if strings.IndexByte(unreserved, c) >= 0 {
			b.WriteByte(c)
			continue
		}
		fmt.Fprintf(&b, "%%%02X", c)
	}
	return b.String()
}

func hmacSHA256(key, data []byte) []byte {
	h := hmac.New(sha256.New, key)
	h.Write(data)
	return h.Sum(nil)
}

package traffic

// Exchange ingest (governance D1, extension path): the operator's browser
// extension records exchanges as it browses and posts them here; they land
// in the same store the HAR import, evidence binder and replay read. The
// wire bytes are rebuilt from structured fields so every record behaves
// exactly like a proxy capture.

import (
	"bytes"
	"context"
	"encoding/base64"
	"fmt"
	"io"
	"net/http"
	"strings"
	"time"
)

// maxIngestBatch bounds one ingest request.
const (
	maxIngestBatch   = 200
	maxIngestBody    = 4 << 20  // per exchange direction
	maxIngestRequest = 16 << 20 // whole payload
)

// MaxIngestRequestBytes is the ingest POST's byte cap (the route enforces
// it before decoding).
const MaxIngestRequestBytes = maxIngestRequest

// Exchange is one structured exchange from an external recorder.
type Exchange struct {
	Method     string            `json:"method"`
	URL        string            `json:"url"`
	Status     int               `json:"status,omitempty"`
	StartedAt  string            `json:"started_at,omitempty"` // RFC3339; optional
	DurationMS int64             `json:"duration_ms,omitempty"`
	Request    *Direction        `json:"request,omitempty"`
	Response   *Direction        `json:"response,omitempty"`
	Headers    map[string]string `json:"headers,omitempty"` // legacy flat form (request headers)
}

// Direction is one half of an exchange.
type Direction struct {
	Headers map[string]string `json:"headers,omitempty"`
	BodyB64 string            `json:"body_base64,omitempty"`
	Status  int               `json:"status,omitempty"` // response only; overrides Exchange.Status
}

// ImportExchanges stores a batch of externally captured exchanges. Entries
// with a bad URL are skipped and reported, not fatal (a page may hold a
// chrome-extension or data URL that cannot be replayed anyway).
func ImportExchanges(ctx context.Context, store Store, taskID string, exchanges []Exchange) (*ImportResult, error) {
	if len(exchanges) == 0 {
		return nil, fmt.Errorf("traffic: ingest carries no exchanges")
	}
	if len(exchanges) > maxIngestBatch {
		return nil, fmt.Errorf("traffic: ingest exceeds the %d exchange cap", maxIngestBatch)
	}
	res := &ImportResult{}
	for i, e := range exchanges {
		rec, rawReq, rawResp, err := e.wire()
		if err != nil {
			res.Skipped++
			res.Errors = append(res.Errors, fmt.Sprintf("exchange %d: %v", i, err))
			continue
		}
		rec.TaskID = taskID
		if err := store.Put(ctx, rec, rawReq, rawResp); err != nil {
			res.Skipped++
			res.Errors = append(res.Errors, fmt.Sprintf("exchange %d: %v", i, err))
			continue
		}
		res.Imported++
	}
	return res, nil
}

// wire renders the exchange as a traffic record plus raw wire bytes.
func (e *Exchange) wire() (*Record, []byte, []byte, error) {
	method := strings.ToUpper(strings.TrimSpace(e.Method))
	if method == "" {
		method = http.MethodGet
	}
	url := strings.TrimSpace(e.URL)
	if !strings.HasPrefix(url, "http://") && !strings.HasPrefix(url, "https://") {
		return nil, nil, nil, fmt.Errorf("url must be http(s), got %q", truncateStr(url, 80))
	}
	started := time.Now().UTC()
	if e.StartedAt != "" {
		if t, err := time.Parse(time.RFC3339Nano, e.StartedAt); err == nil {
			started = t.UTC()
		}
	}
	rec := &Record{
		Method:     method,
		URL:        url,
		Status:     e.Status,
		StartedAt:  started,
		DurationMS: e.DurationMS,
	}

	reqBody, err := decodeBodyBytes(e.Request)
	if err != nil {
		return nil, nil, nil, fmt.Errorf("request body: %w", err)
	}
	req, err := http.NewRequest(method, url, bytes.NewReader(reqBody))
	if err != nil {
		return nil, nil, nil, fmt.Errorf("bad request: %w", err)
	}
	applyDirection(req.Header, e.Request)
	// The legacy flat form: request headers directly on the exchange.
	for k, v := range e.Headers {
		if k != "" {
			req.Header.Set(k, v)
		}
	}
	rawReq, err := DumpRequestBytes(req)
	if err != nil {
		return nil, nil, nil, fmt.Errorf("request wire: %w", err)
	}

	respStatus := e.Status
	if e.Response != nil && e.Response.Status != 0 {
		respStatus = e.Response.Status
	}
	respBody, err := decodeBodyBytes(e.Response)
	if err != nil {
		return nil, nil, nil, fmt.Errorf("response body: %w", err)
	}
	resp := &http.Response{
		StatusCode:    respStatus,
		ProtoMajor:    1,
		ProtoMinor:    1,
		Header:        http.Header{},
		Body:          io.NopCloser(bytes.NewReader(respBody)),
		ContentLength: int64(len(respBody)),
	}
	if respStatus > 0 {
		resp.Status = fmt.Sprintf("%d %s", respStatus, http.StatusText(respStatus))
	}
	applyDirection(resp.Header, e.Response)
	rawResp, err := DumpResponseBytes(resp)
	if err != nil {
		return nil, nil, nil, fmt.Errorf("response wire: %w", err)
	}
	if rec.Status == 0 {
		rec.Status = respStatus
	}
	return rec, rawReq, rawResp, nil
}

// decodeBodyBytes base64-decodes one direction's body, enforcing the cap.
func decodeBodyBytes(d *Direction) ([]byte, error) {
	if d == nil || d.BodyB64 == "" {
		return nil, nil
	}
	if len(d.BodyB64) > base64.StdEncoding.EncodedLen(maxIngestBody)+8 {
		return nil, fmt.Errorf("body exceeds the %d byte cap", maxIngestBody)
	}
	raw, err := base64.StdEncoding.DecodeString(d.BodyB64)
	if err != nil {
		return nil, err
	}
	if len(raw) > maxIngestBody {
		return nil, fmt.Errorf("body exceeds the %d byte cap", maxIngestBody)
	}
	return raw, nil
}

func applyDirection(h http.Header, d *Direction) {
	if d == nil {
		return
	}
	for k, v := range d.Headers {
		if k != "" {
			h.Set(k, v)
		}
	}
}

func truncateStr(s string, n int) string {
	if len(s) <= n {
		return s
	}
	return s[:n] + "..."
}

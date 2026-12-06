package traffic

// HAR 1.2 export. The console's export button and archive flows both go
// through here; import lands with the archive work (P6).

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/url"
	"sort"
	"time"
	"unicode/utf8"
)

type harLog struct {
	Log harLogBody `json:"log"`
}

type harLogBody struct {
	Version string     `json:"version"`
	Creator harCreator `json:"creator"`
	Pages   []any      `json:"pages"`
	Entries []harEntry `json:"entries"`
}

type harCreator struct {
	Name    string `json:"name"`
	Version string `json:"version"`
}

type harEntry struct {
	StartedDateTime string      `json:"startedDateTime"`
	Time            float64     `json:"time"`
	Request         harRequest  `json:"request"`
	Response        harResponse `json:"response"`
	Cache           struct{}    `json:"cache"`
	Timings         harTimings  `json:"timings"`
}

type harRequest struct {
	Method      string      `json:"method"`
	URL         string      `json:"url"`
	HTTPVersion string      `json:"httpVersion"`
	Headers     []harHeader `json:"headers"`
	QueryString []harHeader `json:"queryString"`
	HeadersSize int         `json:"headersSize"`
	BodySize    int         `json:"bodySize"`
	PostData    *harPost    `json:"postData,omitempty"`
}

type harResponse struct {
	Status      int         `json:"status"`
	StatusText  string      `json:"statusText"`
	HTTPVersion string      `json:"httpVersion"`
	Headers     []harHeader `json:"headers"`
	HeadersSize int         `json:"headersSize"`
	BodySize    int         `json:"bodySize"`
	Content     harContent  `json:"content"`
	RedirectURL string      `json:"redirectURL"`
}

type harHeader struct {
	Name  string `json:"name"`
	Value string `json:"value"`
}

type harPost struct {
	MimeType string `json:"mimeType"`
	Text     string `json:"text,omitempty"`
}

type harContent struct {
	Size     int    `json:"size"`
	MimeType string `json:"mimeType"`
	Text     string `json:"text,omitempty"`
	Encoding string `json:"encoding,omitempty"`
}

type harTimings struct {
	Send    float64 `json:"send"`
	Wait    float64 `json:"wait"`
	Receive float64 `json:"receive"`
}

// HAR renders a task's captured traffic as a HAR 1.2 document. newest entries
// last, matching the spec's chronological expectation.
func HAR(ctx context.Context, store Store, taskID string, limit int) ([]byte, error) {
	recs, err := store.List(ctx, taskID, limit)
	if err != nil {
		return nil, err
	}
	sort.SliceStable(recs, func(i, j int) bool { return recs[i].StartedAt.Before(recs[j].StartedAt) })

	out := harLog{Log: harLogBody{
		Version: "1.2",
		Creator: harCreator{Name: "ZERQON", Version: "2.1"},
		Entries: make([]harEntry, 0, len(recs)),
	}}
	for _, rec := range recs {
		_, rawReq, rawResp, err := store.Get(ctx, rec.ID)
		if err != nil {
			continue // a missing blob must not sink the whole export
		}
		entry := harEntry{
			StartedDateTime: rec.StartedAt.UTC().Format(time.RFC3339Nano),
			Time:            float64(rec.DurationMS),
			Timings:         harTimings{Send: 0, Wait: float64(rec.DurationMS), Receive: 0},
		}
		if req, err := ParseRequest(rawReq); err == nil {
			entry.Request = harRequest{
				Method:      req.Method,
				URL:         absoluteURL(req),
				HTTPVersion: req.Proto,
				Headers:     harHeaders(req.Header),
				QueryString: harQuery(req.URL),
				HeadersSize: len(rawReq),
				BodySize:    len(harBodyText(rawReq)),
			}
			if body := harBodyText(rawReq); len(body) > 0 {
				entry.Request.PostData = &harPost{MimeType: req.Header.Get("Content-Type"), Text: string(body)}
			}
		}
		if decoded, resp, err := ResponseBody(rawResp); err == nil && resp != nil {
			raw := decoded
			text, encoding := harText(raw)
			entry.Response = harResponse{
				Status:      resp.StatusCode,
				StatusText:  resp.Status,
				HTTPVersion: resp.Proto,
				Headers:     harHeaders(resp.Header),
				HeadersSize: len(rawResp),
				BodySize:    len(raw),
				Content: harContent{
					Size:     len(raw),
					MimeType: resp.Header.Get("Content-Type"),
					Text:     text,
					Encoding: encoding,
				},
			}
		}
		out.Log.Entries = append(out.Log.Entries, entry)
	}
	return json.MarshalIndent(out, "", "  ")
}

func harHeaders(h http.Header) []harHeader {
	out := make([]harHeader, 0, len(h))
	for k, vv := range h {
		for _, v := range vv {
			out = append(out, harHeader{Name: k, Value: v})
		}
	}
	sort.SliceStable(out, func(i, j int) bool { return out[i].Name < out[j].Name })
	return out
}

func harQuery(u *url.URL) []harHeader {
	if u == nil {
		return nil
	}
	q := u.Query()
	out := make([]harHeader, 0, len(q))
	for k, vv := range q {
		for _, v := range vv {
			out = append(out, harHeader{Name: k, Value: v})
		}
	}
	sort.SliceStable(out, func(i, j int) bool { return out[i].Name < out[j].Name })
	return out
}

// harBodyText slices the body off a raw wire message.
func harBodyText(raw []byte) []byte {
	idx := bytes.Index(raw, []byte("\r\n\r\n"))
	if idx < 0 {
		return nil
	}
	return raw[idx+4:]
}

// harText keeps valid UTF-8 inline and base64s anything else.
func harText(b []byte) (string, string) {
	if utf8.Valid(b) {
		return string(b), ""
	}
	return base64.StdEncoding.EncodeToString(b), "base64"
}

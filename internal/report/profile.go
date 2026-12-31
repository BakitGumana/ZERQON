package report

import (
	"bytes"
	"encoding/json"
	"fmt"
	"net/url"
	"regexp"
	"strings"

	"github.com/BakitGumana/zerqon/internal/redact"
)

// Redact returns a copy of d with every string value masked for the profile.
// Masking the data instead of the rendered document keeps JSON, SARIF and
// DOCX well-formed. The public profile also masks the target's own host.
func Redact(d *Data, profile redact.Profile) (*Data, error) {
	if profile == redact.ProfileInternal {
		return d, nil
	}
	raw, err := json.Marshal(d)
	if err != nil {
		return nil, fmt.Errorf("report: redact: %w", err)
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	var tree any
	if err := dec.Decode(&tree); err != nil {
		return nil, fmt.Errorf("report: redact: %w", err)
	}
	var target *regexp.Regexp
	if host := targetHost(d); profile == redact.ProfilePublic && host != "" {
		target = regexp.MustCompile(`(?i)` + regexp.QuoteMeta(host))
	}
	var walk func(any) any
	walk = func(v any) any {
		switch t := v.(type) {
		case string:
			t = redact.Mask(t, profile)
			if target != nil {
				t = target.ReplaceAllString(t, "[REDACTED-TARGET]")
			}
			return t
		case []any:
			for i := range t {
				t[i] = walk(t[i])
			}
		case map[string]any:
			for k := range t {
				t[k] = walk(t[k])
			}
		}
		return v
	}
	if raw, err = json.Marshal(walk(tree)); err != nil {
		return nil, fmt.Errorf("report: redact: %w", err)
	}
	masked := &Data{}
	if err := json.Unmarshal(raw, masked); err != nil {
		return nil, fmt.Errorf("report: redact: %w", err)
	}
	return masked, nil
}

func targetHost(d *Data) string {
	if d.Scan == nil {
		return ""
	}
	target := d.Scan.Target
	if !strings.Contains(target, "://") {
		target = "http://" + target
	}
	u, err := url.Parse(target)
	if err != nil {
		return ""
	}
	return u.Hostname()
}

// RenderProfile masks d, renders it, then re-scans the result. Hits mean
// something identifying survived: the caller must not ship the document.
func RenderProfile(d *Data, format string, profile redact.Profile) ([]byte, []redact.Hit, error) {
	masked, err := Redact(d, profile)
	if err != nil {
		return nil, nil, err
	}
	out, err := Render(masked, format)
	if err != nil || profile == redact.ProfileInternal {
		return out, nil, err
	}
	scan := out
	if strings.EqualFold(format, "docx") { // zipped: scan its source data
		if scan, err = json.MarshalIndent(masked, "", "  "); err != nil {
			return nil, nil, err
		}
	}
	return out, redact.Verify(string(scan), profile), nil
}

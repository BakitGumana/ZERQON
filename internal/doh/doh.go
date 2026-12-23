// Package doh implements DNS-over-HTTPS lookups (JSON API, Cloudflare and
// Google style) so DNS traffic can leave through the same encrypted channel
// as the scan (--doh https://cloudflare-dns.com/dns-query).
package doh

import (
	"context"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"
)

// QTYPE values from RFC 1035.
const (
	typeA   = 1
	typeNS  = 2
	typeTXT = 16
	typeMX  = 15
)

type answer struct {
	Name string `json:"name"`
	Type int    `json:"type"`
	Data string `json:"data"`
}

type response struct {
	Status int      `json:"Status"`
	Answer []answer `json:"Answer"`
}

// Client queries a DoH JSON endpoint.
type Client struct {
	URL   string
	HTTP  *http.Client
	Limit int // max answers per lookup (0 = no limit)
}

func New(resolverURL string) *Client {
	return &Client{URL: resolverURL, HTTP: &http.Client{Timeout: 10 * time.Second}}
}

func (c *Client) query(ctx context.Context, name string, qtype int) ([]answer, error) {
	v := url.Values{}
	v.Set("name", name)
	v.Set("type", strconv.Itoa(qtype))
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, c.URL+"?"+v.Encode(), nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Accept", "application/dns-json")
	resp, err := c.HTTP.Do(req)
	if err != nil {
		return nil, err
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("doh: resolver returned %d", resp.StatusCode)
	}
	var out response
	if err := json.NewDecoder(resp.Body).Decode(&out); err != nil {
		return nil, fmt.Errorf("doh: decode: %w", err)
	}
	if out.Status != 0 {
		return nil, fmt.Errorf("doh: resolver status %d for %s", out.Status, name)
	}
	return out.Answer, nil
}

// LookupHost returns A (and AAAA) addresses.
func (c *Client) LookupHost(ctx context.Context, host string) ([]string, error) {
	var ips []string
	for _, qtype := range []int{typeA, 28} { // 28 = AAAA
		ans, err := c.query(ctx, host, qtype)
		if err != nil {
			continue
		}
		for _, a := range ans {
			ips = append(ips, a.Data)
			if c.Limit > 0 && len(ips) >= c.Limit {
				return ips, nil
			}
		}
	}
	if len(ips) == 0 {
		return nil, fmt.Errorf("doh: no addresses for %s", host)
	}
	return ips, nil
}

// LookupTXT returns TXT record strings (unquoted).
func (c *Client) LookupTXT(ctx context.Context, host string) ([]string, error) {
	ans, err := c.query(ctx, host, typeTXT)
	if err != nil {
		return nil, err
	}
	var out []string
	for _, a := range ans {
		out = append(out, strings.Trim(a.Data, `"`))
	}
	if len(out) == 0 {
		return nil, fmt.Errorf("doh: no TXT for %s", host)
	}
	return out, nil
}

// LookupMX returns MX records.
func (c *Client) LookupMX(ctx context.Context, host string) ([]*net.MX, error) {
	ans, err := c.query(ctx, host, typeMX)
	if err != nil {
		return nil, err
	}
	var out []*net.MX
	for _, a := range ans {
		pref, host2 := parsePref(a.Data)
		out = append(out, &net.MX{Host: host2, Pref: pref})
	}
	if len(out) == 0 {
		return nil, fmt.Errorf("doh: no MX for %s", host)
	}
	return out, nil
}

// LookupNS returns NS records.
func (c *Client) LookupNS(ctx context.Context, host string) ([]*net.NS, error) {
	ans, err := c.query(ctx, host, typeNS)
	if err != nil {
		return nil, err
	}
	var out []*net.NS
	for _, a := range ans {
		out = append(out, &net.NS{Host: strings.TrimSuffix(a.Data, ".")})
	}
	if len(out) == 0 {
		return nil, fmt.Errorf("doh: no NS for %s", host)
	}
	return out, nil
}

// parsePref splits "10 mail.example.com." into (10, "mail.example.com").
func parsePref(data string) (uint16, string) {
	fields := strings.Fields(strings.TrimSpace(data))
	if len(fields) != 2 {
		return 0, strings.TrimSuffix(data, ".")
	}
	pref, err := strconv.Atoi(fields[0])
	if err != nil {
		return 0, strings.TrimSuffix(data, ".")
	}
	return uint16(pref), strings.TrimSuffix(fields[1], ".")
}

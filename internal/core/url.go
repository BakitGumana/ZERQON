package core

import (
	"net/url"
	"strings"
)

// BaseURL returns the scheme://host[:port] form of a target, preserving
// whatever scheme/port the caller gave (https:// assumed otherwise).
func BaseURL(target string) (string, error) {
	t := strings.TrimSpace(target)
	if !strings.Contains(t, "://") {
		t = "https://" + t
	}
	u, err := url.Parse(t)
	if err != nil {
		return "", err
	}
	if u.Host == "" {
		return "", ErrNoTarget
	}
	if u.Scheme == "" {
		u.Scheme = "https"
	}
	u.Path, u.RawQuery, u.Fragment = "", "", ""
	return u.String(), nil
}

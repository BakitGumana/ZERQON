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

// PathVariants returns the same URL with filter-evading path shapes
// (--normalize-paths): trailing slash, dot-segment, double-slash and case
// variations. The first entry is always the original URL.
func PathVariants(rawURL string) []string {
	u, err := url.Parse(rawURL)
	if err != nil || u.Path == "" || u.Path == "/" {
		return []string{rawURL}
	}
	out := []string{rawURL}
	path := u.Path

	if !strings.HasSuffix(path, "/") {
		v := *u
		v.Path = path + "/"
		out = append(out, v.String())
	}
	v := *u
	v.Path = strings.Replace(path, "/", "/./", 1)
	out = append(out, v.String())
	v2 := *u
	v2.Path = strings.Replace(path, "/", "//", 1)
	out = append(out, v2.String())
	segs := strings.Split(path, "/")
	for i := range segs {
		if segs[i] != "" {
			segs[i] = flipCase(segs[i])
			break
		}
	}
	v3 := *u
	v3.Path = strings.Join(segs, "/")
	if v3.Path != path {
		out = append(out, v3.String())
	}
	return out
}

func flipCase(s string) string {
	b := []byte(s)
	for i := range b {
		if b[i] >= 'a' && b[i] <= 'z' {
			b[i] -= 32
		} else if b[i] >= 'A' && b[i] <= 'Z' {
			b[i] += 32
		}
	}
	return string(b)
}

package browserauth

import (
	"fmt"
	"net/url"
	"os"
	"strings"
)

// hostOf extracts the lowercase hostname from a target URL or bare host.
func hostOf(target string) (string, error) {
	t := strings.TrimSpace(target)
	if t == "" {
		return "", fmt.Errorf("empty target")
	}
	if !strings.Contains(t, "://") {
		t = "https://" + t
	}
	u, err := url.Parse(t)
	if err != nil {
		return "", err
	}
	h := u.Hostname()
	if h == "" {
		return "", fmt.Errorf("target has no hostname")
	}
	return strings.ToLower(h), nil
}

// tempProfileDir creates a throwaway Chrome user-data directory so the
// capture window never touches the operator's real browser profile.
func tempProfileDir() string {
	dir, err := os.MkdirTemp("", "rmw-login-*")
	if err != nil {
		// chromedp falls back to its own temp dir when UserDataDir is empty
		return ""
	}
	return dir
}

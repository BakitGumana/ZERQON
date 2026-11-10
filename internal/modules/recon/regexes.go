package recon

import "regexp"

var (
	hrefRe      = regexp.MustCompile(`(?i)<a[^>]+href=["']([^"']+)["']`)
	inputNameRe = regexp.MustCompile(`(?i)<input[^>]+name=["']([^"']+)["']`)
)

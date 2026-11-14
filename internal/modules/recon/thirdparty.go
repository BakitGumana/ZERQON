package recon

import (
	"net/http"
	"time"
)

// thirdPartyClient bounds OSINT lookups (crt.sh, wayback, subdomain
// sources) so a slow or hanging third-party service can never stall a scan.
var thirdPartyClient = &http.Client{Timeout: 20 * time.Second}

package tools

// ChatKit assembles the chat tier's registry: the standard set plus the
// shaped recon/discovery tools. Every tool rides the same pipeline (budget,
// rules, asks, sandbox); the shaped wrappers only own the argv mapping in
// and the JSON parse out (see shaped.go).
//
// Name note: the shaped versions carry the SAME names as the exploiter
// tier's Passthrough tools (port_scan, sub_enum, http_probe, ...) so the
// catalog reads identically across tiers. They are separate registries -
// ChatKit never registers a Passthrough.

// ChatKit returns the chat tier's tool registry.
func ChatKit() (*Registry, error) {
	r, err := Standard()
	if err != nil {
		return nil, err
	}
	for _, t := range []Tool{
		// tier 1 recon (shaped)
		SubEnum{},
		DNSLookup{},
		PortScan{},
		HTTPProbe{},
		WhatWebTool{},
		KatanaCrawl{},
		WaybackTool{},
		// tier 2 discovery (shaped; sqli/xss_scan are RiskWrite -> asks)
		VulnScan{},
		DirFuzz{},
		ParamProbe{},
		XSSScan{},
		SQLiTool{},
		NiktoTool{},
		WPScanTool{},
		SploitSearch{},
		JWTTool{},
	} {
		if err := r.Register(t, false); err != nil { // command-shaped: always the sandbox
			return nil, err
		}
	}
	return r, nil
}

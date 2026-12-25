package tools

// Phase B widening: the chat tier's in-process additions. The browser, the
// proxy and the read-only traffic window register alongside the shaped
// catalog; every entry keeps its execution-path declaration (in-process =
// request execution; command-shaped = the sandbox).

import "testing"

func TestChatKitInProcessAdditions(t *testing.T) {
	reg, err := ChatKit()
	if err != nil {
		t.Fatalf("chatkit: %v", err)
	}
	for _, name := range []string{"browser", "proxy", "traffic_search", "traffic_get", "traffic_blob", "diff_identity"} {
		entry, ok := reg.Get(name)
		if !ok {
			t.Fatalf("%s missing from the chat kit", name)
		}
		if !entry.InProcess {
			t.Fatalf("%s must be in-process", name)
		}
	}
	// The shaped recon tools stay command-shaped.
	for _, name := range []string{"sub_enum", "dns_enum", "naabu_sweep", "vuln_scan"} {
		entry, ok := reg.Get(name)
		if !ok {
			t.Fatalf("%s missing from the chat kit", name)
		}
		if entry.InProcess {
			t.Fatalf("%s must ride the sandbox", name)
		}
	}
	// Heavy tier stays hidden without the heavy image.
	if _, ok := reg.Get("msf_run"); ok {
		t.Fatal("msf_run registered without the heavy worker image")
	}
}

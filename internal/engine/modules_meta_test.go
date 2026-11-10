package engine

import "testing"

// Every registry module must have full metadata so the console never shows
// an empty card.
func TestModuleMetaCoversRegistry(t *testing.T) {
	for _, m := range DefaultRegistry() {
		info := ModuleInfoFor(m)
		if info.Name != m.Name() {
			t.Errorf("no metadata for module %q", m.Name())
			continue
		}
		switch {
		case info.Category != "recon" && info.Category != "vuln":
			t.Errorf("%s: bad category %q", m.Name(), info.Category)
		case info.Summary == "":
			t.Errorf("%s: empty summary", m.Name())
		case len(info.Checks) == 0:
			t.Errorf("%s: no checks listed", m.Name())
		case info.How == "":
			t.Errorf("%s: no how", m.Name())
		case info.Where == "":
			t.Errorf("%s: no where", m.Name())
		case len(info.FPGuards) == 0:
			t.Errorf("%s: no fp guards listed", m.Name())
		}
	}
}

// MinMode metadata must come from the module itself.
func TestModuleInfoMinMode(t *testing.T) {
	for _, m := range DefaultRegistry() {
		info := ModuleInfoFor(m)
		if info.MinMode == "" {
			t.Errorf("%s: MinMode not set", m.Name())
		}
	}
}

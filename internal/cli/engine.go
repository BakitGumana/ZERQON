package cli

import (
	"fmt"
	"os"
	"strings"

	"github.com/IloveSinigang666/zerqon/internal/orchestrator"
)

// checkEngine validates --engine. v2 is intentionally a safe no-op in Phase 0:
// selecting it warns and the v1 scanner runs, so scripts written against the
// future flag do not fail while the autonomous engine is being built.
func checkEngine(raw string) error {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "", "v1":
		return nil
	case "v2":
		if orchestrator.Available() {
			return nil
		}
		fmt.Fprintln(os.Stderr,
			"note: --engine=v2 is not wired yet in this build; running the v1 scanner (Phase 0 no-op)")
		return nil
	default:
		return fmt.Errorf("unknown --engine %q (want v1 or v2)", raw)
	}
}

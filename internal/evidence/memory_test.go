package evidence

import (
	"context"
	"strings"
	"testing"
)

// Each advisory writer owns a distinct labeled block, so proof and fix notes
// coexist on one finding instead of overwriting each other.
func TestEvidenceNoteKindsCoexist(t *testing.T) {
	ctx := context.Background()
	m := NewMemoryStore()
	id, _, err := m.AddFinding(ctx, &Finding{TaskID: "s", Title: "t", Severity: SevLow, URL: "https://t.example/x", Fingerprint: "fp"})
	if err != nil {
		t.Fatal(err)
	}
	if err := m.SetFindingEvidenceNote(ctx, id, "proof", "proof looks solid"); err != nil {
		t.Fatal(err)
	}
	if err := m.SetFindingEvidenceNote(ctx, id, "fix", "low effort. encode output"); err != nil {
		t.Fatal(err)
	}
	f, _ := m.GetFinding(ctx, id)
	if !strings.Contains(f.Description, "proof looks solid") {
		t.Fatalf("proof note lost after fix note written: %q", f.Description)
	}
	if !strings.Contains(f.Description, "encode output") {
		t.Fatalf("fix note missing: %q", f.Description)
	}
	// Re-writing one kind leaves the other intact (idempotent per block).
	if err := m.SetFindingEvidenceNote(ctx, id, "proof", "proof looks weak"); err != nil {
		t.Fatal(err)
	}
	f, _ = m.GetFinding(ctx, id)
	if strings.Contains(f.Description, "proof looks solid") || !strings.Contains(f.Description, "proof looks weak") {
		t.Fatalf("proof block not replaced in place: %q", f.Description)
	}
	if !strings.Contains(f.Description, "encode output") {
		t.Fatalf("fix note lost when proof re-written: %q", f.Description)
	}
}

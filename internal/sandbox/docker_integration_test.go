//go:build docker

package sandbox

// Docker integration test: the isolation self-test against a REAL container.
// Requires Docker Desktop/Engine with the alpine image:
//
//	docker pull alpine:3.20
//	go test -tags docker ./internal/sandbox -run TestDockerIsolation
import (
	"context"
	"os/exec"
	"testing"
	"time"
)

func TestDockerIsolationSelfTest(t *testing.T) {
	b := &Docker{DefaultImage: "alpine:3.20"}
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Minute)
	defer cancel()
	if err := b.Ping(ctx); err != nil {
		t.Skipf("docker daemon unavailable: %v", err)
	}
	if out, err := exec.CommandContext(ctx, "docker", "image", "inspect", "alpine:3.20").CombinedOutput(); err != nil {
		t.Skipf("alpine image missing (%v): %s", err, out)
	}
	st := &SelfTest{Backend: b, Image: "alpine:3.20"}
	checks, err := st.Run(ctx, "ZERQON_HOST_CANARY", "leaked")
	if err != nil {
		t.Fatal(err)
	}
	ok, why := Passed(checks)
	for _, c := range checks {
		t.Logf("%-18s ok=%-5v %s", c.Name, c.OK, c.Detail)
	}
	if !ok {
		t.Fatal(why)
	}
}

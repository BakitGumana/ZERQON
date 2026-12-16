package sandbox

// The heavy worker image: a name carrying "heavy" maps to the heavy
// Dockerfile (kali base, tier-3 suite); the standard name keeps the
// standard image. The mapping drives both auto-build paths.

import "testing"

func TestWorkerDockerfileFor(t *testing.T) {
	cases := []struct {
		img, want string
	}{
		{"zerqon-worker:dev", "containers/worker/Dockerfile"},
		{"zerqon-worker-heavy:dev", "containers/worker-heavy/Dockerfile"},
		{"registry.local/zerqon-worker-heavy:2026", "containers/worker-heavy/Dockerfile"},
		{"registry.local/zerqon-worker:custom", "containers/worker/Dockerfile"},
	}
	for _, c := range cases {
		if got := workerDockerfileFor(c.img); got != c.want {
			t.Fatalf("workerDockerfileFor(%q) = %q, want %q", c.img, got, c.want)
		}
	}
}

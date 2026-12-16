package web

// Sandbox posture + setup endpoints (docker level, D3): what every
// sandboxed tier depends on - the daemon, the worker image, the egress
// sidecar image and network headroom - visible and actionable from the
// console instead of buried in docker CLI output.

import (
	"context"
	"net/http"
	"os/exec"
	"strings"
	"sync"
	"time"

	"github.com/IloveSinigang666/zerqon/internal/egress"
	"github.com/IloveSinigang666/zerqon/internal/sandbox"
)

// sandboxPosture is the console's view of the docker level.
type sandboxPosture struct {
	Daemon       bool     `json:"daemon"`
	WorkerImage  bool     `json:"worker_image"`
	EgressImage  bool     `json:"egress_image"`
	TaskNetworks int      `json:"task_networks"`
	HeadroomOK   bool     `json:"headroom_ok"`
	Building     bool     `json:"building,omitempty"`
	Notes        []string `json:"notes,omitempty"`
}

// sandboxBuildState guards the image-build goroutine: one build at a time,
// surviving the request that started it.
var (
	sandboxBuildMu   sync.Mutex
	sandboxBuilding  bool
	sandboxBuildNote string
)

func (s *Server) registerSandbox(mux *http.ServeMux) {
	mux.HandleFunc("GET /api/sandbox/posture", s.getSandboxPosture)
	mux.HandleFunc("POST /api/sandbox/setup", s.postSandboxSetup)
	mux.HandleFunc("POST /api/sandbox/clean", s.postSandboxClean)
}

// sandboxDocker returns a short-timeout docker helper: posture checks must
// fail fast when the daemon is down, not hang the console poll.
func sandboxDocker() (*sandbox.Docker, context.Context, context.CancelFunc) {
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	return &sandbox.Docker{}, ctx, cancel
}

func (s *Server) getSandboxPosture(w http.ResponseWriter, r *http.Request) {
	d, ctx, cancel := sandboxDocker()
	defer cancel()
	p := sandboxPosture{}
	if err := d.Ping(ctx); err != nil {
		p.Daemon = false
		p.Notes = append(p.Notes, "docker daemon down: bash/exec tools refuse (http tools still work); start Docker Desktop or set ZERQON_SANDBOX=off")
		writeJSON(w, http.StatusOK, p)
		return
	}
	p.Daemon = true
	p.WorkerImage = d.ImageExists(ctx, sandbox.WorkerImageFromEnv())
	p.EgressImage = d.ImageExists(ctx, egress.DefaultImage)
	if out, err := exec.CommandContext(ctx, "docker", "network", "ls", "--format", "{{.Name}}", "--filter", "name=zerqon-task-").Output(); err == nil {
		p.TaskNetworks = len(strings.Fields(string(out)))
	}
	// docker's default pools hold ~31 /24s; leave headroom for the new task.
	p.HeadroomOK = p.TaskNetworks < 28
	if !p.WorkerImage {
		p.Notes = append(p.Notes, "worker image missing: bash/exec tools refuse until it is built (Setup builds it; a cold build takes a few minutes)")
	}
	if !p.EgressImage {
		p.Notes = append(p.Notes, "egress sidecar image missing: enforced egress downgrades to the open bridge for new campaigns")
	}
	if !p.HeadroomOK {
		p.Notes = append(p.Notes, "network headroom is exhausted: run Clean (or docker network rm) before the next campaign")
	}
	sandboxBuildMu.Lock()
	p.Building = sandboxBuilding
	if sandboxBuildNote != "" {
		p.Notes = append(p.Notes, sandboxBuildNote)
	}
	sandboxBuildMu.Unlock()
	writeJSON(w, http.StatusOK, p)
}

// postSandboxSetup builds the missing sandbox images in the background: a
// cold build takes minutes, so the request returns immediately and the
// posture poll reports progress.
func (s *Server) postSandboxSetup(w http.ResponseWriter, r *http.Request) {
	sandboxBuildMu.Lock()
	if sandboxBuilding {
		sandboxBuildMu.Unlock()
		writeErr(w, http.StatusConflict, "an image build is already running")
		return
	}
	sandboxBuilding = true
	sandboxBuildNote = "building sandbox images..."
	sandboxBuildMu.Unlock()

	go func() {
		defer func() {
			sandboxBuildMu.Lock()
			sandboxBuilding = false
			sandboxBuildNote = ""
			sandboxBuildMu.Unlock()
		}()
		ctx, cancel := context.WithTimeout(context.Background(), 15*time.Minute)
		defer cancel()
		if err := sandbox.EnsureWorkerImage(ctx, func(msg string) {
			sandboxBuildMu.Lock()
			sandboxBuildNote = msg
			sandboxBuildMu.Unlock()
		}); err != nil {
			sandboxBuildMu.Lock()
			sandboxBuildNote = "worker image build failed: " + err.Error()
			sandboxBuildMu.Unlock()
			return
		}
		m := egress.NewManager()
		if err := m.EnsureImage(ctx); err != nil {
			sandboxBuildMu.Lock()
			sandboxBuildNote = "egress sidecar build failed: " + err.Error()
			sandboxBuildMu.Unlock()
		}
	}()
	writeJSON(w, http.StatusAccepted, map[string]bool{"building": true})
}

// postSandboxClean sweeps empty orphan task networks and reports what went.
func (s *Server) postSandboxClean(w http.ResponseWriter, r *http.Request) {
	ctx, cancel := context.WithTimeout(r.Context(), 2*time.Minute)
	defer cancel()
	removed := egress.NewManager().SweepOrphans(ctx)
	writeJSON(w, http.StatusOK, map[string]any{"removed": removed, "count": len(removed)})
}

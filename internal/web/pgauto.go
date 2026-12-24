package web

// PGAutor brings PostgreSQL up from the double-click launcher without the
// operator opening a terminal. The flow (gap-closure plan G0):
//
//	1. storage.Open() already tried and failed (caller's job)
//	2. docker ps works            → engine already up, no Docker Desktop start
//	3. docker CLI missing         → ErrDockerMissing → guidance screen
//	4. engine down                → start Docker Desktop, poll ≤90s
//	5. container zerqon-pg:
//	     running                → done
//	     exists stopped         → docker start
//	     missing                → docker run (matches storage.PostgresDSN defaults)
//	6. poll pg_isready ≤30s       → caller retries storage.Open() (migrations auto-apply)
//
// Guardrails: only ever touches a container named exactly zerqon-pg (the
// ^zerqon-pg$ filter is exact); never removes containers; data lives in the
// named volume zerqon-pg-data so restarts survive. Other containers are never
// listed, started or inspected beyond the exact-name filter.

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"time"
)

const (
	pgContainerName = "zerqon-pg"
	pgVolumeName    = "zerqon-pg-data"
	pgImage         = "postgres:16-alpine" // matches docker-compose.yml
	pgUser          = "zerqon"             // must match storage.PostgresDSN defaults
	pgPassword      = "zerqon"
	pgDatabase      = "zerqon"
	pgPort          = "5432"
)

// Sentinel errors the guidance screen keys on.
var (
	ErrDockerMissing  = errors.New("docker CLI not found")
	ErrEngineTimeout  = errors.New("docker engine did not come up")
	ErrReadyTimeout   = errors.New("PostgreSQL did not become ready")
	ErrDesktopMissing = errors.New("Docker Desktop not found")
)

// cmdRunner abstracts process execution so the whole flow is testable
// without Docker installed.
type cmdRunner func(ctx context.Context, name string, args ...string) (string, error)

// defaultRun executes a command and returns its combined output.
func defaultRun(ctx context.Context, name string, args ...string) (string, error) {
	c := exec.CommandContext(ctx, name, args...)
	b, err := c.CombinedOutput()
	return string(b), err
}

// PGAutor runs the ensure flow. Zero values are invalid; use NewPGAutor.
type PGAutor struct {
	Out           io.Writer
	Run           cmdRunner
	EngineTimeout time.Duration // docker engine poll cap (default 90s)
	ReadyTimeout  time.Duration // pg_isready poll cap (default 30s)
	Sleep         func(time.Duration)
}

// NewPGAutor builds an autor with production defaults.
func NewPGAutor(out io.Writer) *PGAutor {
	return &PGAutor{
		Out:           out,
		Run:           defaultRun,
		EngineTimeout: 90 * time.Second,
		ReadyTimeout:  30 * time.Second,
		Sleep:         time.Sleep,
	}
}

func (p *PGAutor) step(msg string) {
	if p.Out != nil {
		_, _ = fmt.Fprintln(p.Out, "  "+msg)
	}
}

func (p *PGAutor) pause(d time.Duration) {
	if p.Sleep != nil {
		p.Sleep(d)
	}
}

// Ensure runs steps 2–6. The caller retries storage.Open() on success.
func (p *PGAutor) Ensure(ctx context.Context) error {
	if _, err := p.Run(ctx, "docker", "ps"); err != nil {
		var lookErr *exec.Error
		if errors.As(err, &lookErr) {
			return fmt.Errorf("%w (%v)", ErrDockerMissing, err)
		}
		p.step("starting Docker Desktop…")
		if err := p.startDesktop(ctx); err != nil {
			return err
		}
		if err := p.waitEngine(ctx); err != nil {
			return err
		}
	}
	p.step("checking " + pgContainerName + "…")
	touched, err := p.ensureContainer(ctx)
	if err != nil {
		return err
	}
	if touched {
		p.step("waiting for PostgreSQL…")
	}
	return p.waitReady(ctx)
}

// startDesktop launches Docker Desktop and returns ErrDesktopMissing when no
// install is found. Windows only: the double-click launcher is a Windows
// experience; on other OSes the engine poll times out into the same guidance.
func (p *PGAutor) startDesktop(ctx context.Context) error {
	path, ok := dockerDesktopPath()
	if !ok {
		return fmt.Errorf("%w - start Docker manually, or set ZERQON_DB=sqlite", ErrDesktopMissing)
	}
	if runtime.GOOS == "windows" {
		_, err := p.Run(ctx, "cmd", "/C", "start", "", path) // start "" = window title placeholder
		if err != nil {
			return fmt.Errorf("starting Docker Desktop: %w", err)
		}
	}
	return nil
}

// dockerDesktopPath returns the first Docker Desktop.exe candidate that exists.
func dockerDesktopPath() (string, bool) {
	if runtime.GOOS != "windows" {
		return "", false
	}
	var candidates []string
	if pf := os.Getenv("ProgramFiles"); pf != "" {
		candidates = append(candidates, filepath.Join(pf, "Docker", "Docker", "Docker Desktop.exe"))
	}
	if pf86 := os.Getenv("ProgramFiles(x86)"); pf86 != "" {
		candidates = append(candidates, filepath.Join(pf86, "Docker", "Docker", "Docker Desktop.exe"))
	}
	if la := os.Getenv("LocalAppData"); la != "" {
		candidates = append(candidates, filepath.Join(la, "Docker", "Docker", "Docker Desktop.exe"))
	}
	for _, c := range candidates {
		if st, err := os.Stat(c); err == nil && !st.IsDir() {
			return c, true
		}
	}
	return "", false
}

// waitEngine polls docker ps until the daemon answers or EngineTimeout.
func (p *PGAutor) waitEngine(ctx context.Context) error {
	deadline := time.Now().Add(p.EngineTimeout)
	for {
		if _, err := p.Run(ctx, "docker", "ps"); err == nil {
			return nil
		}
		if !time.Now().Before(deadline) {
			return fmt.Errorf("%w within %s", ErrEngineTimeout, p.EngineTimeout)
		}
		if ctx.Err() != nil {
			return ctx.Err()
		}
		p.pause(2 * time.Second)
	}
}

// ensureContainer implements step 5. The exact-name filter means the output
// can only ever be about zerqon-pg. Returns true when the container was
// created or (re)started - i.e. PostgreSQL needs a readiness wait.
func (p *PGAutor) ensureContainer(ctx context.Context) (bool, error) {
	out, err := p.Run(ctx, "docker", "ps", "-a",
		"--filter", "name=^"+pgContainerName+"$",
		"--format", "{{.Names}}|{{.Status}}")
	if err != nil {
		return false, fmt.Errorf("inspecting containers: %w\n%s", err, indent(out))
	}
	line := strings.TrimSpace(out)
	switch {
	case line == "":
		// missing → create with the DSN-default credentials and a named volume
		if _, err := p.Run(ctx, "docker", "run", "-d",
			"--name", pgContainerName,
			"-e", "POSTGRES_USER="+pgUser,
			"-e", "POSTGRES_PASSWORD="+pgPassword,
			"-e", "POSTGRES_DB="+pgDatabase,
			"-p", pgPort+":5432",
			"-v", pgVolumeName+":/var/lib/postgresql/data",
			pgImage); err != nil {
			return false, fmt.Errorf("creating %s container: %w\n%s", pgContainerName, err, indent(out))
		}
		p.step("created " + pgContainerName + " (first run - data persists in the " + pgVolumeName + " volume)")
		return true, nil
	default:
		// exists → status is "Up …" (running) or "Exited …"/"Created …" (stopped)
		status := line
		if i := strings.Index(line, "|"); i >= 0 {
			status = line[i+1:]
		}
		if !strings.HasPrefix(status, "Up") {
			if _, err := p.Run(ctx, "docker", "start", pgContainerName); err != nil {
				return false, fmt.Errorf("starting %s container: %w\n%s", pgContainerName, err, indent(out))
			}
			p.step("started " + pgContainerName)
			return true, nil
		}
	}
	return false, nil
}

// waitReady polls pg_isready until PostgreSQL answers or ReadyTimeout.
func (p *PGAutor) waitReady(ctx context.Context) error {
	deadline := time.Now().Add(p.ReadyTimeout)
	for {
		if _, err := p.Run(ctx, "docker", "exec", pgContainerName, "pg_isready", "-U", pgUser, "-d", pgDatabase); err == nil {
			return nil
		}
		if !time.Now().Before(deadline) {
			return fmt.Errorf("%w within %s", ErrReadyTimeout, p.ReadyTimeout)
		}
		if ctx.Err() != nil {
			return ctx.Err()
		}
		p.pause(1 * time.Second)
	}
}

// indent prefixes docker output for the failure screen.
func indent(s string) string {
	s = strings.TrimRight(s, "\n")
	if s == "" {
		return ""
	}
	return "    " + strings.ReplaceAll(s, "\n", "\n    ")
}

// ---- env gates ----

// pgWanted reports whether the configured system of record is PostgreSQL
// (the default) - sqlite/file or an unknown value never spawns Docker.
func pgWanted() bool {
	switch strings.ToLower(strings.TrimSpace(os.Getenv("ZERQON_DB"))) {
	case "", "postgres", "postgresql", "pg":
		return true
	default:
		return false
	}
}

// pgAutoEnabled reports whether the launcher may bring PostgreSQL up via
// Docker. On by default (the double-click experience); ZERQON_PG_AUTO=off
// (or 0/false/no) skips auto-start and keeps the current failure screen, so
// scripts and CI never spawn Docker.
func pgAutoEnabled() bool {
	if !pgWanted() {
		return false
	}
	switch strings.ToLower(strings.TrimSpace(os.Getenv("ZERQON_PG_AUTO"))) {
	case "off", "0", "false", "no":
		return false
	default:
		return true
	}
}

// ensurePostgresHook is indirect so launcher tests can stub the Docker flow.
var ensurePostgresHook = EnsurePostgres

// EnsurePostgres runs the auto-start flow when enabled. A nil return means
// "nothing to do or flow succeeded" - the caller retries storage.Open().
func EnsurePostgres(out io.Writer) error {
	if !pgAutoEnabled() {
		return nil
	}
	return NewPGAutor(out).Ensure(context.Background())
}

// EnsurePostgresForced runs the auto-start flow regardless of ZERQON_PG_AUTO
// (the explicit `zerqon web --pg-auto` opt-in). The sqlite/file escape hatch
// still never touches Docker.
func EnsurePostgresForced(out io.Writer) error {
	if !pgWanted() {
		return nil
	}
	return NewPGAutor(out).Ensure(context.Background())
}

// pgFailureScreen prints actionable guidance instead of a raw driver error.
func pgFailureScreen(out io.Writer, cause error) {
	_, _ = fmt.Fprintln(out)
	_, _ = fmt.Fprintln(out, "  PostgreSQL is not reachable - the console could not start.")
	_, _ = fmt.Fprintf(out, "  Cause: %v\n", cause)
	_, _ = fmt.Fprintln(out)
	_, _ = fmt.Fprintln(out, "  Pick one:")
	_, _ = fmt.Fprintln(out, "   1. Start Docker Desktop and relaunch - the zerqon-pg container")
	_, _ = fmt.Fprintln(out, "      will be started for you automatically (this is the default).")
	_, _ = fmt.Fprintln(out, "   2. Run your own PostgreSQL and point ZERQON_PG_DSN (or the")
	_, _ = fmt.Fprintln(out, "      ZERQON_PG_* variables) at it.")
	_, _ = fmt.Fprintln(out, "   3. Use the legacy local file instead:  set ZERQON_DB=sqlite")
	_, _ = fmt.Fprintln(out)
}

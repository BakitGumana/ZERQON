package web

// G0 tests: the Docker auto-start flow is fully scripted through the injected
// cmdRunner - no Docker required. The call log records joined argv so tests
// assert the exact commands (never other containers, never deletes).

import (
	"bytes"
	"context"
	"errors"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"
)

// fakeRunner records every call and answers from a script keyed on the
// command shape.
type fakeRunner struct {
	mu    sync.Mutex
	calls []string
	run   func(args []string) (string, error)
}

func (f *fakeRunner) runner() cmdRunner {
	return func(_ context.Context, name string, args ...string) (string, error) {
		f.mu.Lock()
		defer f.mu.Unlock()
		f.calls = append(f.calls, name+" "+strings.Join(args, " "))
		return f.run(args)
	}
}

func (f *fakeRunner) log() []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]string(nil), f.calls...)
}

// newTestAutor builds a PGAutor with instant sleeps and tight timeouts
// (override EngineTimeout/ReadyTimeout per test).
func newTestAutor(run cmdRunner, out io.Writer) *PGAutor {
	p := NewPGAutor(out)
	p.Run = run
	p.Sleep = func(time.Duration) {}
	p.EngineTimeout = 1 * time.Nanosecond
	p.ReadyTimeout = 1 * time.Nanosecond
	return p
}

func TestPGAutoEnvGates(t *testing.T) {
	cases := []struct {
		db, auto   string
		wantWanted bool
		wantAutoOn bool
	}{
		{"", "", true, true},
		{"postgres", "", true, true},
		{"postgresql", "on", true, true},
		{"pg", "yes", true, true},
		{"postgres", "off", true, false},
		{"postgres", "0", true, false},
		{"postgres", "false", true, false},
		{"postgres", "no", true, false},
		{"sqlite", "", false, false},
		{"file", "", false, false},
		{"bogus", "", false, false}, // unknown ZERQON_DB never spawns Docker
	}
	for _, c := range cases {
		t.Setenv("ZERQON_DB", c.db)
		if c.auto == "" {
			os.Unsetenv("ZERQON_PG_AUTO")
		} else {
			t.Setenv("ZERQON_PG_AUTO", c.auto)
		}
		if got := pgWanted(); got != c.wantWanted {
			t.Errorf("pgWanted(DB=%q) = %v, want %v", c.db, got, c.wantWanted)
		}
		if got := pgAutoEnabled(); got != c.wantAutoOn {
			t.Errorf("pgAutoEnabled(DB=%q, AUTO=%q) = %v, want %v", c.db, c.auto, got, c.wantAutoOn)
		}
	}
}

func TestPGAutorEngineAlreadyUp(t *testing.T) {
	f := &fakeRunner{run: func(args []string) (string, error) {
		switch {
		case args[0] == "ps" && len(args) == 1:
			return "CONTAINER ID IMAGE", nil
		case len(args) > 1 && args[0] == "ps" && args[1] == "-a":
			return pgContainerName + "|Up 2 minutes", nil
		case args[0] == "exec" && args[2] == "pg_isready":
			return "accepting connections", nil
		default:
			return "", errors.New("unexpected call")
		}
	}}
	p := newTestAutor(f.runner(), io.Discard)
	p.EngineTimeout = time.Second
	if err := p.Ensure(context.Background()); err != nil {
		t.Fatalf("Ensure: %v", err)
	}
	// engine reachable → no Docker Desktop start, but container + readiness
	// checks still run (ps -a, then pg_isready)
	for _, c := range f.log() {
		if strings.HasPrefix(c, "cmd") {
			t.Errorf("Docker Desktop started although the engine was already up:\n%s", strings.Join(f.log(), "\n"))
		}
	}
	if !containsCall(f.log(), "docker exec zerqon-pg pg_isready -U zerqon -d zerqon") {
		t.Errorf("readiness never checked; log:\n%s", strings.Join(f.log(), "\n"))
	}
}

func TestPGAutorDockerMissing(t *testing.T) {
	f := &fakeRunner{run: func(args []string) (string, error) {
		return "", &exec.Error{Name: "docker", Err: exec.ErrNotFound}
	}}
	p := newTestAutor(f.runner(), io.Discard)
	err := p.Ensure(context.Background())
	if !errors.Is(err, ErrDockerMissing) {
		t.Fatalf("want ErrDockerMissing, got %v", err)
	}
	if n := len(f.log()); n != 1 {
		t.Errorf("expected exactly one call (docker ps), got %d:\n%s", n, strings.Join(f.log(), "\n"))
	}
}

func TestPGAutorStartsDesktopAndStoppedContainer(t *testing.T) {
	if runtime.GOOS != "windows" {
		t.Skip("Docker Desktop auto-start is Windows-only")
	}
	// The fake counts calls itself (no goroutine, no shared bool): the first
	// engine probe fails (daemon down), everything after the Desktop start
	// succeeds - the same sequence the real flow produces.
	psCalls := 0
	readyCalls := 0
	var desktopPath string
	if pf := os.Getenv("ProgramFiles"); pf != "" {
		desktopPath = filepath.Join(pf, "Docker", "Docker", "Docker Desktop.exe")
		if _, err := os.Stat(desktopPath); err != nil {
			desktopPath = ""
		}
	}
	if desktopPath == "" {
		// provide a fake install so startDesktop proceeds on this machine
		dir := t.TempDir()
		t.Setenv("ProgramFiles", dir)
		desktopPath = filepath.Join(dir, "Docker", "Docker", "Docker Desktop.exe")
		if err := os.MkdirAll(filepath.Dir(desktopPath), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(desktopPath, []byte("fake"), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	f := &fakeRunner{run: func(args []string) (string, error) {
		switch {
		case args[0] == "ps" && len(args) == 1:
			psCalls++
			if psCalls == 1 {
				return "", errors.New("Cannot connect to the Docker daemon")
			}
			return "CONTAINER ID", nil
		case len(args) > 1 && args[0] == "ps" && args[1] == "-a":
			return pgContainerName + "|Exited (137) 3 minutes ago", nil
		case args[0] == "start" && len(args) == 2 && args[1] == pgContainerName:
			return pgContainerName, nil
		case args[0] == "exec" && args[2] == "pg_isready":
			readyCalls++
			if readyCalls == 1 {
				return "not ready", errors.New("exit 1")
			}
			return "accepting connections", nil
		default:
			return "", nil
		}
	}}
	var out bytes.Buffer
	p := newTestAutor(f.runner(), &out)
	p.EngineTimeout = time.Second
	p.ReadyTimeout = time.Second

	if err := p.Ensure(context.Background()); err != nil {
		t.Fatalf("Ensure: %v\nlog:\n%s", err, strings.Join(f.log(), "\n"))
	}
	got := out.String()
	for _, want := range []string{"starting Docker Desktop", "started " + pgContainerName, "waiting for PostgreSQL"} {
		if !strings.Contains(got, want) {
			t.Errorf("progress line %q missing; output:\n%s", want, got)
		}
	}
	if !containsCall(f.log(), "docker start "+pgContainerName) {
		t.Errorf("stopped container never started; log:\n%s", strings.Join(f.log(), "\n"))
	}
	// Docker Desktop must have been launched through cmd start
	var sawDesktop bool
	for _, c := range f.log() {
		if strings.HasPrefix(c, "cmd /C start") && strings.Contains(c, "Docker Desktop.exe") {
			sawDesktop = true
		}
	}
	if !sawDesktop {
		t.Errorf("Docker Desktop never launched; log:\n%s", strings.Join(f.log(), "\n"))
	}
}

func TestPGAutorCreatesContainerExactArgs(t *testing.T) {
	f := &fakeRunner{run: func(args []string) (string, error) {
		switch {
		case args[0] == "ps" && len(args) == 1:
			return "CONTAINER ID", nil
		case len(args) > 1 && args[0] == "ps" && args[1] == "-a":
			return "", nil // container missing
		case args[0] == "exec" && args[2] == "pg_isready":
			return "accepting connections", nil
		default:
			return "", nil
		}
	}}
	p := newTestAutor(f.runner(), io.Discard)
	if err := p.Ensure(context.Background()); err != nil {
		t.Fatalf("Ensure: %v", err)
	}
	want := "docker run -d --name zerqon-pg" +
		" -e POSTGRES_USER=zerqon -e POSTGRES_PASSWORD=zerqon -e POSTGRES_DB=zerqon" +
		" -p 5432:5432" +
		" -v zerqon-pg-data:/var/lib/postgresql/data" +
		" postgres:16-alpine"
	if !containsCall(f.log(), want) {
		t.Errorf("exact docker run argv mismatch; log:\n%s", strings.Join(f.log(), "\n"))
	}
}

func TestPGAutorRunningContainerNotRestarted(t *testing.T) {
	f := &fakeRunner{run: func(args []string) (string, error) {
		switch {
		case args[0] == "ps" && len(args) == 1:
			return "CONTAINER ID", nil
		case len(args) > 1 && args[0] == "ps" && args[1] == "-a":
			return pgContainerName + "|Up 2 minutes", nil
		case args[0] == "exec" && args[2] == "pg_isready":
			return "accepting connections", nil
		default:
			return "", errors.New("unexpected: " + strings.Join(args, " "))
		}
	}}
	p := newTestAutor(f.runner(), io.Discard)
	if err := p.Ensure(context.Background()); err != nil {
		t.Fatalf("Ensure: %v", err)
	}
	for _, c := range f.log() {
		if strings.HasPrefix(c, "docker start") || strings.HasPrefix(c, "docker run") {
			t.Errorf("running container was touched: %s", c)
		}
	}
}

func TestPGAutorReadinessTimeout(t *testing.T) {
	f := &fakeRunner{run: func(args []string) (string, error) {
		switch {
		case args[0] == "ps" && len(args) == 1:
			return "CONTAINER ID", nil
		case len(args) > 1 && args[0] == "ps" && args[1] == "-a":
			return pgContainerName + "|Up 2 minutes", nil
		case args[0] == "exec" && args[2] == "pg_isready":
			return "not ready", errors.New("exit 1")
		default:
			return "", nil
		}
	}}
	p := newTestAutor(f.runner(), io.Discard)
	err := p.Ensure(context.Background())
	if !errors.Is(err, ErrReadyTimeout) {
		t.Fatalf("want ErrReadyTimeout, got %v", err)
	}
	for _, c := range f.log() {
		if strings.HasPrefix(c, "docker start") || strings.HasPrefix(c, "docker run") {
			t.Errorf("container mutated during readiness wait: %s", c)
		}
	}
}

func TestPGAutorEngineTimeout(t *testing.T) {
	if runtime.GOOS != "windows" {
		t.Skip("Docker Desktop auto-start is Windows-only")
	}
	// fake Desktop install so the flow reaches the engine poll
	dir := t.TempDir()
	t.Setenv("ProgramFiles", dir)
	desktop := filepath.Join(dir, "Docker", "Docker", "Docker Desktop.exe")
	if err := os.MkdirAll(filepath.Dir(desktop), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(desktop, []byte("fake"), 0o644); err != nil {
		t.Fatal(err)
	}
	f := &fakeRunner{run: func(args []string) (string, error) {
		if args[0] == "ps" && len(args) == 1 {
			return "", errors.New("Cannot connect to the Docker daemon")
		}
		return "", nil
	}}
	p := newTestAutor(f.runner(), io.Discard)
	err := p.Ensure(context.Background())
	if !errors.Is(err, ErrEngineTimeout) {
		t.Fatalf("want ErrEngineTimeout, got %v", err)
	}
}

func TestPGFailureScreen(t *testing.T) {
	var out bytes.Buffer
	pgFailureScreen(&out, errors.New("dial tcp 127.0.0.1:5432: connect refused"))
	got := out.String()
	for _, want := range []string{
		"PostgreSQL is not reachable",
		"Docker Desktop",
		"ZERQON_PG_DSN",
		"ZERQON_DB=sqlite",
	} {
		if !strings.Contains(got, want) {
			t.Errorf("guidance missing %q; screen:\n%s", want, got)
		}
	}
}

func TestLauncherPGFailurePath(t *testing.T) {
	// simulate "docker unavailable": hook fails, launcher prints the guidance
	// screen instead of a raw driver error.
	pg, err := freePort()
	if err != nil {
		t.Fatal(err)
	}
	t.Setenv("ZERQON_DB", "postgres")
	t.Setenv("ZERQON_PG_HOST", "127.0.0.1")
	t.Setenv("ZERQON_PG_PORT", strconv.Itoa(pg))
	os.Unsetenv("ZERQON_PG_AUTO")

	restore := ensurePostgresHook
	ensurePostgresHook = func(io.Writer) error { return ErrDockerMissing }
	defer func() { ensurePostgresHook = restore }()

	var out lockWriter
	errCh := make(chan error, 1)
	go func() { errCh <- runLauncher(strings.NewReader("n\n"), &out, make(chan os.Signal, 1)) }()

	select {
	case err := <-errCh:
		if err == nil || !strings.Contains(err.Error(), "PostgreSQL is not reachable") {
			t.Fatalf("want guidance error, got %v", err)
		}
	case <-time.After(30 * time.Second):
		t.Fatal("launcher did not return")
	}
	s := out.String()
	for _, want := range []string{"PostgreSQL is not reachable", "ZERQON_DB=sqlite"} {
		if !strings.Contains(s, want) {
			t.Errorf("failure screen missing %q; output:\n%s", want, s)
		}
	}
}

func containsCall(calls []string, want string) bool {
	for _, c := range calls {
		if c == want {
			return true
		}
	}
	return false
}

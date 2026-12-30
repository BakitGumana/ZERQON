package web

import (
	"bufio"
	"context"
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"runtime"
	"syscall"
	"time"

	"github.com/IloveSinigang666/zerqon/internal/egress"
	webembed "github.com/IloveSinigang666/zerqon/web"

	"github.com/IloveSinigang666/zerqon/internal/storage"
)

// LaunchInteractive is the double-click experience on Windows: ask to open
// the browser, start the console on a free localhost port, print the URL,
// and serve until Ctrl+C. Static assets are resolved from web/dist relative
// to the working directory or the executable.
func LaunchInteractive() error {
	stop := make(chan os.Signal, 1)
	signal.Notify(stop, os.Interrupt, syscall.SIGTERM)
	return runLauncher(os.Stdin, os.Stdout, stop)
}

// runLauncher is the testable core of the double-click launcher.
func runLauncher(stdin io.Reader, stdout io.Writer, stop <-chan os.Signal) error {
	staticDir := resolveStaticDir()

	port, err := freePort()
	if err != nil {
		return fmt.Errorf("no free port: %w", err)
	}
	addr := fmt.Sprintf("127.0.0.1:%d", port)
	// Bind before announcing the console as ready: printing the URL first
	// let clients race ListenAndServe, and another process could steal the
	// port in the gap.
	ln, err := net.Listen("tcp", addr)
	if err != nil {
		return fmt.Errorf("listen on %s: %w", addr, err)
	}
	defer func() { _ = ln.Close() }()
	token := newLaunchToken()

	st, err := storage.Open()
	if err != nil && pgAutoEnabled() {
		// Double-click experience (gap-closure plan G0): bring PostgreSQL up
		// via Docker before giving up. The flow prints its own progress lines.
		if ensureErr := ensurePostgresHook(stdout); ensureErr == nil {
			st, err = storage.Open()
		}
	}
	if err != nil {
		pgFailureScreen(stdout, err)
		return fmt.Errorf("PostgreSQL is not reachable - see the steps above")
	}
	defer func() { _ = st.Close() }()

	_, _ = fmt.Fprintln(stdout, "ZERQON - v2 console")
	_, _ = fmt.Fprintln(stdout)

	consoleURL := "http://" + addr + "/?zerqon_token=" + token
	if askYesNo(stdin, stdout, "Open the web console now? [Y/n]") {
		openBrowser(consoleURL)
	}

	lanIP := lanAddress()
	_, _ = fmt.Fprintln(stdout)
	_, _ = fmt.Fprintf(stdout, "  Console ready:  %s\n", consoleURL)
	if lanIP != "" {
		_, _ = fmt.Fprintf(stdout, "  (bound to localhost only - not reachable from other devices as %s)\n", lanIP)
	}
	if staticDir == "" {
		if _, ok := webembed.UI(); ok {
			_, _ = fmt.Fprintln(stdout, "  Serving the console UI embedded in this binary (no web/dist on disk).")
		} else {
			_, _ = fmt.Fprintln(stdout)
			_, _ = fmt.Fprintln(stdout, "  NOTE: no console UI found on disk or embedded - the API works, but the UI is missing.")
			_, _ = fmt.Fprintln(stdout, "  Build it with: npm --prefix web install && npm --prefix web run build")
		}
		_, _ = fmt.Fprintln(stdout, "        Build it with:  npm install && npm run build  (inside web/)")
	}
	_, _ = fmt.Fprintln(stdout)
	_, _ = fmt.Fprintln(stdout, "  Press Ctrl+C (or close this window) to stop.")

	console := NewWithToken(st, staticDir, token)
	console.AttachV2(st, DefaultTrafficBlobDir())

	// Orphan network sweep at startup and hourly (docker level, D1): killed
	// campaigns leave their internal networks behind, and docker's default
	// address pools hold a few dozen /24s - enough orphans break every
	// future campaign with "all predefined address pools have been fully
	// subnetted". The sweep removes only empty zerqon-task-* networks.
	go func() {
		sweepCtx, sweepCancel := context.WithTimeout(context.Background(), 2*time.Minute)
		if n := len(egress.NewManager().SweepOrphans(sweepCtx)); n > 0 {
			_, _ = fmt.Fprintf(stdout, "  swept %d orphan task network(s) left by killed campaigns\n", n)
		}
		sweepCancel()
		ticker := time.NewTicker(time.Hour)
		defer ticker.Stop()
		for range ticker.C {
			ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
			egress.NewManager().SweepOrphans(ctx)
			cancel()
		}
	}()

	srv := &http.Server{Handler: console.Handler()}
	errCh := make(chan error, 1)
	go func() { errCh <- srv.Serve(ln) }()

	select {
	case <-stop:
		_, _ = fmt.Fprintln(stdout, "\nstopping…")
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		_ = srv.Shutdown(ctx)
		return nil
	case err := <-errCh:
		if err != nil && err != http.ErrServerClosed {
			return err
		}
		return nil
	}
}

// ResolveStaticDir finds the built console UI. Exported so the CLI can use
// the same candidates as the double-click launcher.
func ResolveStaticDir() string {
	return resolveStaticDir()
}

// resolveStaticDir finds the built console UI. Candidates, in order:
// ./web/dist, <exe dir>/web/dist, <exe dir>/../web/dist (the exe lives in
// dist/, so the project root is one level up when launched from Explorer).
func resolveStaticDir() string {
	candidates := []string{
		filepath.Join("web", "dist"),
	}
	if exe, err := os.Executable(); err == nil {
		exeDir := filepath.Dir(exe)
		candidates = append(candidates,
			filepath.Join(exeDir, "web", "dist"),
			filepath.Join(exeDir, "..", "web", "dist"),
		)
	}
	for _, c := range candidates {
		if st, err := os.Stat(filepath.Join(c, "index.html")); err == nil && !st.IsDir() {
			return c
		}
	}
	return ""
}

// freePort asks the OS for an available localhost port.
func freePort() (int, error) {
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return 0, err
	}
	defer func() { _ = l.Close() }()
	return l.Addr().(*net.TCPAddr).Port, nil
}

// lanAddress returns the machine's LAN IP for informational display (best effort).
func lanAddress() string {
	conn, err := net.Dial("udp", "8.8.8.8:80")
	if err != nil {
		return ""
	}
	defer func() { _ = conn.Close() }()
	return conn.LocalAddr().(*net.UDPAddr).IP.String()
}

// newLaunchToken generates the per-launch console auth token: 32 random
// bytes, hex-encoded. One token per launch - restarting the console
// invalidates old links, which is the point.
func newLaunchToken() string {
	b := make([]byte, 32)
	if _, err := rand.Read(b); err != nil {
		// crypto/rand failure is unheard of; fall back to time-based
		return fmt.Sprintf("%x", time.Now().UnixNano())
	}
	return hex.EncodeToString(b)
}

// NewLaunchToken is the exported form for the CLI web command.
func NewLaunchToken() string { return newLaunchToken() }

// FreePort asks the OS for an available localhost port (exported for the
// CLI web command's random-port default).
func FreePort() (int, error) { return freePort() }

// askYesNo prompts on stdin; empty answer defaults to yes.
func askYesNo(stdin io.Reader, stdout io.Writer, prompt string) bool {
	_, _ = fmt.Fprintf(stdout, "%s ", prompt)
	reader := bufio.NewReader(stdin)
	line, err := reader.ReadString('\n')
	if err != nil {
		return true // non-interactive: default to yes
	}
	line = trimSpace(line)
	return line == "" || line == "y" || line == "yes"
}

func trimSpace(s string) string {
	start, end := 0, len(s)
	for start < end && (s[start] == ' ' || s[start] == '\t' || s[start] == '\r' || s[start] == '\n') {
		start++
	}
	for end > start && (s[end-1] == ' ' || s[end-1] == '\t' || s[end-1] == '\r' || s[end-1] == '\n') {
		end--
	}
	return lower2(s[start:end])
}

func lower2(s string) string {
	b := []byte(s)
	for i := range b {
		if b[i] >= 'A' && b[i] <= 'Z' {
			b[i] += 'a' - 'A'
		}
	}
	return string(b)
}

// openBrowser opens the URL in the default browser.
func openBrowser(url string) {
	switch runtime.GOOS {
	case "windows":
		_ = exec.Command("rundll32", "url.dll,FileProtocolHandler", url).Start()
	case "darwin":
		_ = exec.Command("open", url).Start()
	default:
		_ = exec.Command("xdg-open", url).Start()
	}
}

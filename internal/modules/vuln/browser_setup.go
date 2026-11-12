package vuln

import (
	"context"
	"os/exec"
	"runtime"
	"time"

	"github.com/chromedp/chromedp"
)

// headless browser plumbing shared by the browser and dom_xss modules.
// The browser must already be installed (Edge on Windows, Chrome elsewhere);
// when none is found the modules skip honestly rather than fake results.

// browserExecPath finds an installed Chrome-family browser.
// BrowserPath reports the path of an installed Chrome-family browser, for
// the doctor command and tooling outside the modules package.
func BrowserPath() (string, bool) { return browserExecPath() }

func browserExecPath() (string, bool) {
	var candidates []string
	switch runtime.GOOS {
	case "windows":
		candidates = []string{
			`C:\Program Files (x86)\Microsoft\Edge\Application\msedge.exe`,
			`C:\Program Files\Microsoft\Edge\Application\msedge.exe`,
			`C:\Program Files\Google\Chrome\Application\chrome.exe`,
			`C:\Program Files (x86)\Google\Chrome\Application\chrome.exe`,
		}
	case "darwin":
		candidates = []string{
			"/Applications/Google Chrome.app/Contents/MacOS/Google Chrome",
			"/Applications/Microsoft Edge.app/Contents/MacOS/Microsoft Edge",
		}
	default:
		candidates = []string{
			"/usr/bin/chromium", "/usr/bin/chromium-browser",
			"/usr/bin/google-chrome", "/usr/bin/google-chrome-stable",
		}
	}
	for _, p := range candidates {
		if path, err := exec.LookPath(p); err == nil {
			return path, true
		}
	}
	return "", false
}

// newAllocator builds a headless allocator bound to the found browser and
// returns a ready browser context (v0.23 requires NewContext before Run).
func newAllocator(parent context.Context, execPath string) (context.Context, context.CancelFunc) {
	opts := append(chromedp.DefaultExecAllocatorOptions[:],
		chromedp.ExecPath(execPath),
		chromedp.Flag("headless", true),
		chromedp.Flag("disable-gpu", true),
		chromedp.Flag("no-first-run", true),
		chromedp.Flag("disable-extensions", true),
	)
	allocCtx, allocCancel := chromedp.NewExecAllocator(parent, opts...)
	ctx, cancel := chromedp.NewContext(allocCtx)
	return ctx, func() {
		cancel()
		allocCancel()
	}
}

// renderTimeout bounds a single page render.
const renderTimeout = 15 * time.Second

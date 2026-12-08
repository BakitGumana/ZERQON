// zerqon-screens: dev utility — captures screenshots of every console
// screen for visual audits. Usage:
//
//	go run ./cmd/zerqon-screens <baseURL-with-token> <outDir>
//
// Example: go run ./cmd/zerqon-screens "http://127.0.0.1:39451/?zerqon_token=abc" shots
//
// Navigation is by sidebar label (the same clicks a user makes): hash
// routing only persists findings deep links, so #/screen URLs never drive
// the SPA to other screens.
package main

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"time"

	"github.com/chromedp/chromedp"
)

// screens mirrors web/src/navigation/sidebar.ts NAV_LEAVES order (plus
// landing): name = output file, label = the sidebar/nav text to click.
var screens = []struct {
	name  string
	label string // "" = landing (pre-launch)
}{
	{"landing", ""},
	{"chat", "Chat"},
	{"dashboard", "Dashboard"},
	{"scan", "New task"},
	{"autonomous", "Autonomous"},
	{"live", "Live"},
	{"history", "History"},
	{"compare", "Compare"},
	{"findings", "All findings"},
	{"ai", "AI analyst"},
	{"reasoning", "Reasoning"},
	{"export", "Export"},
	{"target", "Target"},
	{"recon", "Recon"},
	{"extracted", "Extracted"},
	{"traffic", "Traffic"},
	{"coverage", "Coverage"},
	{"workspaces", "Workspaces"},
	{"brain", "Brain"},
	{"scraper", "Scraper"},
	{"hammer", "Hammer"},
	{"repeater", "Repeater"},
	{"agentregistry", "Registry"},
	{"agents", "AI loop"},
	{"llm", "LLM"},
	{"logs", "Logs"},
	{"interceptrules", "Rules"},
	{"approvals", "Approvals"},
	{"modules", "Modules"},
	{"templates", "Templates"},
	{"settings", "Settings"},
}

// navClickJS finds the sidebar button with the given label and clicks it.
// Works in both sidebar modes: the .nav-label span carries the text; when
// the rail is collapsed the label lives in aria-label instead.
const navClickJS = `(() => {
  const lbl = %q;
  const btn = [...document.querySelectorAll("button.nav-link")].find(el => {
    const t = el.querySelector(".nav-label")?.textContent?.trim();
    const a = el.getAttribute("aria-label")?.trim();
    return t === lbl || a === lbl;
  });
  if (!btn) return "notfound:" + lbl;
  btn.click();
  return "clicked:" + lbl;
})()`

// themeJS pins the palette before the SPA reads it: localStorage is the
// stored preference, data-theme is what the CSS keys on.
const themeJS = `(() => {
  localStorage.setItem("zerqon.theme", %q);
  document.documentElement.dataset.theme = %q;
  return "theme:" + %q;
})()`

func main() {
	if len(os.Args) < 3 {
		fmt.Println("usage: zerqon-screens <baseURL-with-token> <outDir>")
		os.Exit(1)
	}
	base, outDir := os.Args[1], os.Args[2]
	_ = os.MkdirAll(outDir, 0o755)

	for _, vp := range []struct {
		w, h int64
		tag  string
	}{
		{1440, 900, "desktop"},
		{1024, 768, "tablet"},
		{390, 844, "mobile"},
	} {
		for _, theme := range []string{"dark", "light"} {
			capturePass(base, outDir, vp.tag, vp.w, vp.h, theme)
		}
	}
}

// capturePass walks every screen in one viewport/theme combination.
func capturePass(base, outDir, tag string, w, h int64, theme string) {
	{
		// fresh browser per pass: a clean context guarantees the landing
		// page, and the theme rides localStorage before the SPA reads it
		ctx, cancel := chromedp.NewExecAllocator(context.Background(),
			append(chromedp.DefaultExecAllocatorOptions[:],
				chromedp.Flag("headless", true),
				chromedp.Flag("disable-gpu", true),
				chromedp.Flag("hide-scrollbars", true),
			)...)
		ctx, cancel2 := chromedp.NewContext(ctx)
		ctx, cancel3 := context.WithTimeout(ctx, 10*time.Minute)
		if _, err := chromedp.Run(ctx, chromedp.EmulateViewport(w, h)); err != nil {
			fmt.Println("viewport:", err)
			os.Exit(1)
		}
		launched := false
		for _, s := range screens {
			if s.label != "" {
				// enter the console once, then click through the sidebar;
				// the SPA holds screen state
				if !launched {
					if _, err := chromedp.Run(ctx, chromedp.Steps(
						chromedp.Navigate(base),
						chromedp.Sleep(700*time.Millisecond),
					)); err != nil {
						fmt.Printf("%s/%s launch: %v\n", tag, s.name, err)
						break
					}
					if _, err := chromedp.Run(ctx, chromedp.Evaluate[string](fmt.Sprintf(themeJS, theme, theme, theme))); err != nil {
						fmt.Printf("%s theme: %v\n", tag, err)
					}
					if _, err := chromedp.Run(ctx, chromedp.Steps(
						chromedp.Sleep(300*time.Millisecond),
						chromedp.Click(chromedp.CSS(".land-cta")),
						chromedp.Sleep(800*time.Millisecond),
					)); err != nil {
						fmt.Printf("%s/%s click: %v\n", tag, s.name, err)
						break
					}
					launched = true
				}
				res, err := chromedp.Run(ctx, chromedp.Evaluate[string](fmt.Sprintf(navClickJS, s.label)))
				if err != nil || res != "clicked:"+s.label {
					fmt.Printf("%s/%s nav: %v (%s)\n", tag, s.name, err, res)
					continue
				}
			} else if theme == "light" {
				// the landing shot needs the palette flipped too
				if _, err := chromedp.Run(ctx, chromedp.Steps(
					chromedp.Navigate(base),
					chromedp.Sleep(700*time.Millisecond),
				)); err != nil {
					fmt.Printf("%s/landing nav: %v\n", tag, err)
					continue
				}
				if _, err := chromedp.Run(ctx, chromedp.Evaluate[string](fmt.Sprintf(themeJS, theme, theme, theme))); err != nil {
					fmt.Printf("%s/landing theme: %v\n", tag, err)
				}
			}
			if _, err := chromedp.Run(ctx, chromedp.Steps(
				chromedp.Sleep(900*time.Millisecond),
			)); err != nil {
				fmt.Printf("%s/%s: %v\n", tag, s.name, err)
				continue
			}
			shot, err := chromedp.Run(ctx, chromedp.FullScreenshot(100))
			if err != nil {
				fmt.Printf("%s/%s shot: %v\n", tag, s.name, err)
				continue
			}
			name := filepath.Join(outDir, fmt.Sprintf("%s-%s-%s.png", tag, theme, s.name))
			if err := os.WriteFile(name, shot, 0o644); err != nil {
				fmt.Println("write:", err)
				continue
			}
			fmt.Println("saved", name)
		}
		cancel3()
		cancel2()
		cancel()
	}
}

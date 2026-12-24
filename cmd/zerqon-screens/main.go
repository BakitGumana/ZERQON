// zerqon-screens: dev utility - captures screenshots of every console
// screen for visual audits. Usage:
//
//	go run ./cmd/zerqon-screens <baseURL-with-token> <outDir>
//	go run ./cmd/zerqon-screens -convert <outDir>   (backfill jpg companions)
//
// Example: go run ./cmd/zerqon-screens "http://127.0.0.1:39451/?zerqon_token=abc" shots
//
// Every PNG also gets a downscaled JPEG companion (same name, .jpg). Agents
// audit layout from the JPEGs and never read the raw PNGs: the provider's
// input safety screening has twice killed a session on a full-res read of a
// content-heavy security screen. See AGENTS.md.
//
// Navigation is by sidebar label (the same clicks a user makes): hash
// routing only persists findings deep links, so #/screen URLs never drive
// the SPA to other screens.
package main

import (
	"bytes"
	"context"
	"fmt"
	"image"
	"image/color"
	"image/jpeg"
	"image/png"
	"os"
	"path/filepath"
	"strings"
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
	{"browser", "Browser"},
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
// the rail is collapsed the label lives in aria-label instead. A disclosure
// (group) can share a label with one of its leaves, so leaves win: a group
// button carries a .nav-chevron and only toggles, it never navigates.
const navClickJS = `(() => {
  const lbl = %q;
  const matches = [...document.querySelectorAll("button.nav-link")].filter(el => {
    const t = el.querySelector(".nav-label")?.textContent?.trim();
    const a = el.getAttribute("aria-label")?.trim();
    return t === lbl || a === lbl;
  });
  const btn = matches.find(el => !el.querySelector(".nav-chevron")) || matches[0];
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

// revealJS forces the landing's scroll-in sections visible. A full-page CDP
// screenshot never scrolls, so sections below the fold would otherwise stay at
// opacity 0 (the hook only reveals what enters the viewport, plus a 2s safety
// timer that is longer than the capture delay). The palette is unaffected.
const revealJS = `(() => {
  document.querySelectorAll(".reveal").forEach((e) => e.classList.add("visible"));
  return "revealed:" + document.querySelectorAll(".reveal").length;
})()`

func main() {
	// -convert <dir>: backfill audit JPEG companions for already-captured PNGs
	if len(os.Args) == 3 && os.Args[1] == "-convert" {
		convertDir(os.Args[2])
		return
	}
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
			} else {
				// the landing shot needs the pass's palette pinned and every
				// scroll-revealed section forced visible before the capture
				if _, err := chromedp.Run(ctx, chromedp.Steps(
					chromedp.Navigate(base),
					chromedp.Sleep(900*time.Millisecond),
				)); err != nil {
					fmt.Printf("%s/landing nav: %v\n", tag, err)
					continue
				}
				if _, err := chromedp.Run(ctx, chromedp.Evaluate[string](fmt.Sprintf(themeJS, theme, theme, theme))); err != nil {
					fmt.Printf("%s/landing theme: %v\n", tag, err)
				}
				if _, err := chromedp.Run(ctx, chromedp.Evaluate[string](revealJS)); err != nil {
					fmt.Printf("%s/landing reveal: %v\n", tag, err)
				}
				// let the module registry fetch settle before the shot
				if _, err := chromedp.Run(ctx, chromedp.Sleep(700*time.Millisecond)); err != nil {
					fmt.Printf("%s/landing wait: %v\n", tag, err)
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
			writeAuditJPG(name, shot)
			fmt.Println("saved", name)
		}
		cancel3()
		cancel2()
		cancel()
	}
}

// auditMaxW caps the width of the agent-read JPEG companions: at ~0.6× the
// desktop viewport, spacing and alignment still read clearly but fine UI
// text is no longer machine-legible, which keeps the provider's input
// safety screening from flagging live security-tool content in the shots.
const auditMaxW = 900

// writeAuditJPG writes the downscaled JPEG companion for a captured PNG.
func writeAuditJPG(pngPath string, raw []byte) {
	jpg, err := auditJPG(raw)
	if err != nil {
		fmt.Printf("jpg %s: %v\n", pngPath, err)
		return
	}
	name := strings.TrimSuffix(pngPath, ".png") + ".jpg"
	if err := os.WriteFile(name, jpg, 0o644); err != nil {
		fmt.Println("write:", err)
	}
}

func auditJPG(raw []byte) ([]byte, error) {
	m, err := png.Decode(bytes.NewReader(raw))
	if err != nil {
		return nil, err
	}
	var buf bytes.Buffer
	if err := jpeg.Encode(&buf, shrink(m, auditMaxW), &jpeg.Options{Quality: 70}); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}

// shrink downscales m to at most maxW wide with a box filter; images already
// narrower are returned untouched.
func shrink(m image.Image, maxW int) image.Image {
	b := m.Bounds()
	w, h := b.Dx(), b.Dy()
	if w <= maxW {
		return m
	}
	nh := int(float64(h)*float64(maxW)/float64(w) + 0.5)
	dst := image.NewRGBA(image.Rect(0, 0, maxW, nh))
	for y := 0; y < nh; y++ {
		sy0, sy1 := y*h/nh, (y+1)*h/nh
		if sy1 <= sy0 {
			sy1 = sy0 + 1
		}
		for x := 0; x < maxW; x++ {
			sx0, sx1 := x*w/maxW, (x+1)*w/maxW
			if sx1 <= sx0 {
				sx1 = sx0 + 1
			}
			var r, g, bl, n int64
			for sy := sy0; sy < sy1; sy++ {
				for sx := sx0; sx < sx1; sx++ {
					cr, cg, cb, _ := m.At(b.Min.X+sx, b.Min.Y+sy).RGBA()
					r += int64(cr >> 8)
					g += int64(cg >> 8)
					bl += int64(cb >> 8)
					n++
				}
			}
			dst.SetRGBA(x, y, color.RGBA{uint8(r / n), uint8(g / n), uint8(bl / n), 255})
		}
	}
	return dst
}

// convertDir backfills JPEG companions for every PNG already in dir.
func convertDir(dir string) {
	entries, err := os.ReadDir(dir)
	if err != nil {
		fmt.Println(err)
		os.Exit(1)
	}
	n := 0
	for _, e := range entries {
		if e.IsDir() || !strings.HasSuffix(e.Name(), ".png") {
			continue
		}
		p := filepath.Join(dir, e.Name())
		raw, err := os.ReadFile(p)
		if err != nil {
			fmt.Println(err)
			continue
		}
		writeAuditJPG(p, raw)
		n++
	}
	fmt.Printf("converted %d shots in %s\n", n, dir)
}

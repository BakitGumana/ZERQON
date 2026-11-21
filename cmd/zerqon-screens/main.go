// zerqon-screens: dev utility — captures screenshots of every console
// screen for visual audits. Usage:
//
//	go run ./cmd/zerqon-screens <baseURL-with-token> <outDir>
//
// Example: go run ./cmd/zerqon-screens "http://127.0.0.1:39451/?zerqon_token=abc" shots
package main

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"time"

	"github.com/chromedp/chromedp"
)

var screens = []struct {
	name string
	hash string // "" = landing
}{
	{"landing", ""},
	{"dashboard", "#/dashboard"},
	{"scan", "#/scan"},
	{"workspaces", "#/workspaces"},
	{"history", "#/history"},
	{"modules", "#/modules"},
	{"templates", "#/templates"},
	{"settings", "#/settings"},
	{"reasoning", "#/reasoning"},
	{"target", "#/target"},
	{"brain", "#/brain"},
	{"extracted", "#/extracted"},
	{"compare", "#/compare"},
	{"repeater", "#/repeater"},
	{"export", "#/export"},
	{"findings", "#/findings"},
}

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
		{1600, 900, "desktop"},
		{390, 844, "mobile"},
	} {
		// fresh browser per viewport: hash routing keeps state, a clean
		// context guarantees each pass starts on the landing page
		ctx, cancel := chromedp.NewExecAllocator(context.Background(),
			append(chromedp.DefaultExecAllocatorOptions[:],
				chromedp.Flag("headless", true),
				chromedp.Flag("disable-gpu", true),
				chromedp.Flag("hide-scrollbars", true),
			)...)
		ctx, cancel2 := chromedp.NewContext(ctx)
		ctx, cancel3 := context.WithTimeout(ctx, 10*time.Minute)
		if _, err := chromedp.Run(ctx, chromedp.EmulateViewport(vp.w, vp.h)); err != nil {
			fmt.Println("viewport:", err)
			os.Exit(1)
		}
		for _, s := range screens {
			url := base
			if s.hash != "" {
				url = base + s.hash
			}
			if _, err := chromedp.Run(ctx, chromedp.Steps(
				chromedp.Navigate(url),
				chromedp.Sleep(900*time.Millisecond),
			)); err != nil {
				fmt.Printf("%s/%s: %v\n", vp.tag, s.name, err)
				continue
			}
			shot, err := chromedp.Run(ctx, chromedp.FullScreenshot(100))
			if err != nil {
				fmt.Printf("%s/%s shot: %v\n", vp.tag, s.name, err)
				continue
			}
			name := filepath.Join(outDir, fmt.Sprintf("%s-%s.png", vp.tag, s.name))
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

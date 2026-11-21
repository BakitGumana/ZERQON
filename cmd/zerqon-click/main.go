// zerqon-click: dev utility — navigate, optionally click an element by text,
// then screenshot. Usage: go run ./cmd/zerqon-click <url> <outFile> [clickText] [w] [h]
package main

import (
	"context"
	"fmt"
	"os"
	"strconv"
	"time"

	"github.com/chromedp/chromedp"
)

func main() {
	if len(os.Args) < 3 {
		fmt.Println("usage: zerqon-click <url> <out.png> [clickText] [width] [height]")
		os.Exit(1)
	}
	url, out := os.Args[1], os.Args[2]
	// Positional args after <out> are [clickText] [w] [h], but PowerShell
	// strips EMPTY string arguments ("") when invoking native commands —
	// callers omitting the click arg had the width silently become the
	// click text and the height the width (900x900 captures). So: a numeric
	// first extra arg means the click was omitted.
	rest := os.Args[3:]
	isNum := func(s string) bool { _, err := strconv.ParseInt(s, 10, 64); return err == nil }
	click := ""
	if len(rest) > 0 && !isNum(rest[0]) {
		click = rest[0]
		rest = rest[1:]
	}
	w, h := int64(1600), int64(900)
	if len(rest) > 0 {
		w, _ = strconv.ParseInt(rest[0], 10, 64)
	}
	if len(rest) > 1 {
		h, _ = strconv.ParseInt(rest[1], 10, 64)
	}

	ctx, cancel := chromedp.NewExecAllocator(context.Background(),
		append(chromedp.DefaultExecAllocatorOptions[:],
			chromedp.Flag("headless", true), chromedp.Flag("hide-scrollbars", true))...)
	ctx, cancel2 := chromedp.NewContext(ctx)
	ctx, cancel3 := context.WithTimeout(ctx, 2*time.Minute)
	defer cancel()
	defer cancel2()
	defer cancel3()

	if _, err := chromedp.Run(ctx, chromedp.EmulateViewport(w, h)); err != nil {
		fmt.Println("viewport:", err)
		os.Exit(1)
	}
	if _, err := chromedp.Run(ctx, chromedp.Navigate(url)); err != nil {
		fmt.Println("nav:", err)
		os.Exit(1)
	}
	if _, err := chromedp.Run(ctx, chromedp.Sleep(1200*time.Millisecond)); err != nil {
		fmt.Println("sleep:", err)
		os.Exit(1)
	}
	if click != "" {
		expr := fmt.Sprintf(`(function(){const t=%q;const els=[...document.querySelectorAll('button,.tab,.pchip,.nav-item')];const e=els.find(x=>x.textContent.trim().includes(t));if(!e)return 'not found';e.click();return 'clicked';})()`, click)
		msg, err := chromedp.Run(ctx, chromedp.Evaluate[string](expr))
		if err != nil {
			fmt.Println("click:", err)
			os.Exit(1)
		}
		fmt.Println(msg)
		if _, err := chromedp.Run(ctx, chromedp.Sleep(900*time.Millisecond)); err != nil {
			fmt.Println("sleep:", err)
			os.Exit(1)
		}
	}
	// CaptureScreenshot (viewport) instead of FullScreenshot: the full-page
	// capture re-applies window metrics at capture time, which re-renders
	// the page at the DEFAULT window size — screenshots came out showing
	// the mobile layout regardless of the emulated width.
	shot, err := chromedp.Run(ctx, chromedp.CaptureScreenshot())
	if err != nil {
		fmt.Println("shot:", err)
		os.Exit(1)
	}
	if err := os.WriteFile(out, shot, 0o644); err != nil {
		fmt.Println("write:", err)
		os.Exit(1)
	}
	fmt.Println("saved", out)
}

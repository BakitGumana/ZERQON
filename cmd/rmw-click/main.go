// rmw-click: dev utility — navigate, optionally click an element by text,
// then screenshot. Usage: go run ./cmd/rmw-click <url> <outFile> [clickText] [w] [h]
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
		fmt.Println("usage: rmw-click <url> <out.png> [clickText] [width] [height]")
		os.Exit(1)
	}
	url, out := os.Args[1], os.Args[2]
	click := ""
	if len(os.Args) > 3 {
		click = os.Args[3]
	}
	w, h := int64(1600), int64(900)
	if len(os.Args) > 4 {
		w, _ = strconv.ParseInt(os.Args[4], 10, 64)
	}
	if len(os.Args) > 5 {
		h, _ = strconv.ParseInt(os.Args[5], 10, 64)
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
	shot, err := chromedp.Run(ctx, chromedp.FullScreenshot(100))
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

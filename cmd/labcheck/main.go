package main

// Throwaway DOM check for the console's lab screen (AGENTS.md: verify UI
// text/structure via the DOM, never by reading screenshots at full
// resolution). Usage:
//
//	go run ./cmd/labcheck <console-url-with-token>

import (
	"context"
	"fmt"
	"os"
	"time"

	"github.com/chromedp/chromedp"
)

const navClickJS = `(() => {
  if (!document.querySelector("button.nav-link")) {
    const launch = [...document.querySelectorAll("button,a")].find(b =>
      /launch console/i.test((b.textContent || "").trim()));
    if (launch) { launch.click(); return "launched"; }
    return "nolanding";
  }
  const matches = [...document.querySelectorAll("button.nav-link")].filter(el => {
    const t = el.querySelector(".nav-label")?.textContent?.trim();
    const a = el.getAttribute("aria-label")?.trim();
    return t === "Lab" || a === "Lab";
  });
  if (!matches.length) return "notfound";
  matches[0].click();
  return "clicked";
})()`

func eval[T any](ctx context.Context, expr string) T {
	v, err := chromedp.Run(ctx, chromedp.Evaluate[T](expr))
	if err != nil {
		fmt.Fprintln(os.Stderr, "labcheck evaluate:", err)
		os.Exit(1)
	}
	return v
}

func main() {
	if len(os.Args) < 2 {
		fmt.Fprintln(os.Stderr, "usage: labcheck <console-url-with-token>")
		os.Exit(2)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	ctx, _ = chromedp.NewContext(ctx)
	if _, err := chromedp.Run(ctx, chromedp.Steps(
		chromedp.Navigate(os.Args[1]),
		chromedp.Sleep(2000*time.Millisecond),
	)); err != nil {
		fmt.Fprintln(os.Stderr, "labcheck:", err)
		os.Exit(1)
	}
	nav := eval[string](ctx, navClickJS)
	if _, err := chromedp.Run(ctx, chromedp.Sleep(1200*time.Millisecond)); err != nil {
		fmt.Fprintln(os.Stderr, "labcheck:", err)
		os.Exit(1)
	}
	if nav == "launched" {
		nav = eval[string](ctx, navClickJS)
		if _, err := chromedp.Run(ctx, chromedp.Sleep(700*time.Millisecond)); err != nil {
			fmt.Fprintln(os.Stderr, "labcheck:", err)
			os.Exit(1)
		}
	}
	heading := eval[string](ctx, `(document.querySelector("h2")?.textContent || "").trim()`)
	bar := eval[string](ctx, `(() => {
		const bar = [...document.querySelectorAll("span")].find(s => /RUNS$/.test(s.textContent.trim()));
		return bar ? bar.textContent.trim() : "";
	})()`)
	termLines := eval[int](ctx, `(() => {
		const term = document.querySelector('div[aria-label="live model activity"]');
		if (!term) return -1;
		return term.children.length;
	})()`)
	termText := eval[string](ctx, `(() => {
		const term = document.querySelector('div[aria-label="live model activity"]');
		return term ? term.innerText.slice(0, 200) : "";
	})()`)

	fmt.Printf("nav=%q heading=%q progress=%q termLines=%d\n", nav, heading, bar, termLines)
	fmt.Printf("terminal preview: %q\n", termText)
	if heading != "LAB" || bar == "" || termLines < 0 {
		fmt.Fprintln(os.Stderr, "labcheck: screen did not render as expected")
		os.Exit(1)
	}
	fmt.Println("labcheck: OK")
}

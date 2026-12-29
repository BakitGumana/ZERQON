package main

// Throwaway DOM check for the autonomous screen's live model output panel
// (AGENTS.md: verify UI via the DOM, never raw screenshots). Usage:
//
//	go run ./cmd/labcheck <console-url-with-token> <task-id>

import (
	"context"
	"fmt"
	"os"
	"strings"
	"time"

	"github.com/chromedp/chromedp"
)

func eval[T any](ctx context.Context, expr string) T {
	v, err := chromedp.Run(ctx, chromedp.Evaluate[T](expr))
	if err != nil {
		fmt.Fprintln(os.Stderr, "labcheck evaluate:", err)
		os.Exit(1)
	}
	return v
}

func main() {
	if len(os.Args) < 3 {
		fmt.Fprintln(os.Stderr, "usage: labcheck <console-url-with-token> <task-id>")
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
	// Landing -> launch console -> Tasks -> Autonomous.
	nav := eval[string](ctx, `(() => {
		if (!document.querySelector("button.nav-link")) {
			const launch = [...document.querySelectorAll("button,a")].find(b => /launch console/i.test((b.textContent || "").trim()));
			if (launch) { launch.click(); return "launched"; }
		}
		return "app";
	})()`)
	if _, err := chromedp.Run(ctx, chromedp.Sleep(900*time.Millisecond)); err != nil {
		os.Exit(1)
	}
	if nav == "launched" {
		eval[string](ctx, `(() => {
			const sys = [...document.querySelectorAll("button.nav-parent")].find(b => /system/i.test(b.textContent));
			if (sys) sys.click();
			return "ok";
		})()`)
		if _, err := chromedp.Run(ctx, chromedp.Sleep(400*time.Millisecond)); err != nil {
			os.Exit(1)
		}
	}
	_ = nav
	clicked := eval[string](ctx, `(() => {
		const matches = [...document.querySelectorAll("button.nav-link")].filter(el =>
			(el.querySelector(".nav-label")?.textContent?.trim() || "") === "Autonomous");
		if (!matches.length) return "notfound";
		matches[0].click();
		return "clicked";
	})()`)
	if _, err := chromedp.Run(ctx, chromedp.Sleep(1500*time.Millisecond)); err != nil {
		os.Exit(1)
	}
	// The panel renders for the selected task; the newest task is selected
	// automatically. Scroll it into view and read its state.
	_ = clicked
	heading := eval[string](ctx, `(() => {
		const h = [...document.querySelectorAll("h3")].find(h => /Model output - live/.test(h.textContent));
		return h ? h.textContent.trim() : "";
	})()`)
	panelText := eval[string](ctx, `(() => {
		const h = [...document.querySelectorAll("h3")].find(h => /Model output - live/.test(h.textContent));
		if (!h) return "";
		let el = h.closest(".panel");
		if (!el) return "";
		el.scrollIntoView({ block: "center" });
		return el.innerText.slice(0, 600);
	})()`)
	fmt.Printf("heading=%q\npanel=%q\n", heading, strings.TrimSpace(panelText))
	if heading == "" || !strings.Contains(panelText, "THINKING") {
		fmt.Fprintln(os.Stderr, "labcheck: model output panel missing or empty")
		os.Exit(1)
	}
	fmt.Println("labcheck: OK")
}

// zerqon-probe: dev utility - evaluates layout geometry in the live console
// for layout audits. Usage: go run ./cmd/zerqon-probe <baseURL-with-token> [exprJS|@file] [viewportWidth]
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
	if len(os.Args) < 2 {
		fmt.Println("usage: zerqon-probe <baseURL-with-token> [jsExpr]")
		os.Exit(1)
	}
	base := os.Args[1]
	ctx, cancel := chromedp.NewExecAllocator(context.Background(),
		append(chromedp.DefaultExecAllocatorOptions[:], chromedp.Flag("headless", true))...)
	ctx, cancel2 := chromedp.NewContext(ctx)
	ctx, cancel3 := context.WithTimeout(ctx, 2*time.Minute)
	defer cancel()
	defer cancel2()
	defer cancel3()

	expr := "document.title"
	if len(os.Args) > 2 {
		expr = os.Args[2]
		// "@path" reads the expression from a file, which avoids the shell's
		// native-argument quote mangling for long scripts.
		if len(expr) > 1 && expr[0] == '@' {
			data, err := os.ReadFile(expr[1:])
			if err != nil {
				fmt.Println("read expr:", err)
				os.Exit(1)
			}
			expr = string(data)
		}
	}
	vw := int64(0)
	if len(os.Args) > 3 {
		vw, _ = strconv.ParseInt(os.Args[3], 10, 64)
	}
	if vw > 0 {
		if _, err := chromedp.Run(ctx, chromedp.EmulateViewport(vw, 900)); err != nil {
			fmt.Println("viewport:", err)
			os.Exit(1)
		}
	}
	var out string
	if _, err := chromedp.Run(ctx, chromedp.Steps(
		chromedp.Navigate(base),
		chromedp.Sleep(1200*time.Millisecond),
	)); err != nil {
		fmt.Println("nav:", err)
		os.Exit(1)
	}
	v, err := chromedp.Run(ctx, chromedp.Evaluate[string](expr, chromedp.EvalAwaitPromise))
	if err != nil {
		fmt.Println("eval:", err)
		os.Exit(1)
	}
	out = v
	fmt.Println(out)
}

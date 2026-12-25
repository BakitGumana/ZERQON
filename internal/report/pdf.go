package report

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"time"

	"github.com/chromedp/chromedp"

	"github.com/IloveSinigang666/zerqon/internal/modules/vuln"
)

// RenderPDF renders an HTML report to PDF using a headless Chrome/Edge
// (the same browser the dom_xss module drives). Returns the PDF bytes.
func RenderPDF(html []byte) ([]byte, error) {
	execPath, ok := vuln.BrowserPath()
	if !ok {
		return nil, fmt.Errorf("pdf export needs Chrome or Edge installed (none found)")
	}
	// write the report to a temp file: data-URLs overflow on big reports
	dir, err := os.MkdirTemp("", "rmw-pdf")
	if err != nil {
		return nil, err
	}
	defer func() { _ = os.RemoveAll(dir) }()
	htmlPath := filepath.Join(dir, "report.html")
	if err := os.WriteFile(htmlPath, html, 0o644); err != nil {
		return nil, err
	}

	// same allocator posture as the browser modules (headroom for slow starts)
	opts := append(chromedp.DefaultExecAllocatorOptions[:],
		chromedp.ExecPath(execPath),
		chromedp.Flag("headless", true),
		chromedp.Flag("disable-gpu", true),
		chromedp.Flag("no-first-run", true),
		chromedp.WSURLReadTimeout(45*time.Second),
	)
	if vuln.NeedsNoSandbox() {
		opts = append(opts, chromedp.Flag("no-sandbox", true))
	}
	allocCtx, allocCancel := chromedp.NewExecAllocator(context.Background(), opts...)
	defer allocCancel()
	ctx, cancel := chromedp.NewContext(allocCtx)
	defer cancel()
	ctx, timeout := context.WithTimeout(ctx, 45*time.Second)
	defer timeout()

	// navigate, then print: chromedp v0.23's Do runs a mixed sequence, and
	// PrintToPDF is the typed action that returns the bytes
	if err := chromedp.Do(ctx,
		chromedp.Navigate("file://"+filepath.ToSlash(htmlPath)),
		chromedp.WaitReady("body"),
	); err != nil {
		return nil, fmt.Errorf("pdf render: %w", err)
	}
	pdf, err := chromedp.Run[[]byte](ctx, chromedp.PrintToPDF())
	if err != nil {
		return nil, fmt.Errorf("pdf print: %w", err)
	}
	if len(pdf) == 0 {
		return nil, fmt.Errorf("pdf render produced no output")
	}
	return pdf, nil
}

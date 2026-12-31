package report

import (
	"context"
	"errors"
	"fmt"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/chromedp/chromedp"

	"github.com/BakitGumana/zerqon/internal/modules/vuln"
)

// A PDF takes a few seconds. A first browser that needs longer than
// pdfFirstTry is most likely stuck, so the next one starts; that one gets
// the time a slow machine needs.
const (
	pdfFirstTry = 12 * time.Second
	pdfNextTry  = 45 * time.Second
)

// RenderPDF renders an HTML report to PDF using a headless Chrome/Edge
// (the same browser the dom_xss module drives). Returns the PDF bytes.
// A browser sometimes does not start (an update, a busy machine), so every
// installed one gets a try, and a lone one gets two.
func RenderPDF(html []byte) ([]byte, error) {
	browsers := vuln.BrowserPaths()
	if len(browsers) == 0 {
		return nil, errors.New("pdf export needs Chrome or Edge installed (none found)")
	}
	if len(browsers) == 1 {
		browsers = append(browsers, browsers[0])
	}
	// write the report to a temp file: data-URLs overflow on big reports
	dir, err := os.MkdirTemp("", "zerqon-pdf")
	if err != nil {
		return nil, err
	}
	defer func() { _ = os.RemoveAll(dir) }()
	htmlPath := filepath.Join(dir, "report.html")
	if err := os.WriteFile(htmlPath, html, 0o600); err != nil {
		return nil, err
	}
	path := filepath.ToSlash(htmlPath)
	page := (&url.URL{Scheme: "file", Path: "/" + strings.TrimPrefix(path, "/")}).String()

	var errs []error
	limit := pdfFirstTry
	for _, b := range browsers {
		pdf, err := printPDF(b, page, limit)
		limit = pdfNextTry
		if err == nil {
			return pdf, nil
		}
		errs = append(errs, fmt.Errorf("%s: %w", filepath.Base(b), err))
	}
	return nil, fmt.Errorf("the browser could not make the PDF: %w", errors.Join(errs...))
}

func printPDF(execPath, page string, limit time.Duration) ([]byte, error) {
	// same allocator posture as the browser modules
	opts := append(chromedp.DefaultExecAllocatorOptions[:],
		chromedp.ExecPath(execPath),
		chromedp.Flag("headless", true),
		chromedp.Flag("disable-gpu", true),
		chromedp.Flag("no-first-run", true),
		chromedp.WSURLReadTimeout(limit),
	)
	if vuln.NeedsNoSandbox() {
		opts = append(opts, chromedp.Flag("no-sandbox", true))
	}
	allocCtx, allocCancel := chromedp.NewExecAllocator(context.Background(), opts...)
	defer allocCancel()
	ctx, cancel := chromedp.NewContext(allocCtx)
	defer cancel()
	ctx, timeout := context.WithTimeout(ctx, limit)
	defer timeout()

	// navigate, then print: chromedp v0.23's Do runs a mixed sequence, and
	// PrintToPDF is the typed action that returns the bytes
	if err := chromedp.Do(ctx, chromedp.Navigate(page), chromedp.WaitReady("body")); err != nil {
		return nil, fmt.Errorf("pdf render: %w", err)
	}
	// Without the background the severity colors are not printed at all.
	pdf, err := chromedp.Run[[]byte](ctx, chromedp.PrintToPDF(
		chromedp.PDFPaper(chromedp.PaperA4),
		chromedp.PDFMargin(0.6),
		chromedp.PDFPrintBackground(),
		chromedp.PDFHeaderTemplate("<span></span>"),
		chromedp.PDFFooterTemplate(`<div style="font:8px sans-serif;color:#555;width:100%;padding:0 0.6in;display:flex;justify-content:space-between"><span class="title"></span><span>Page <span class="pageNumber"></span> of <span class="totalPages"></span></span></div>`),
	))
	if err != nil {
		return nil, fmt.Errorf("pdf print: %w", err)
	}
	if len(pdf) == 0 {
		return nil, errors.New("pdf render produced no output")
	}
	return pdf, nil
}

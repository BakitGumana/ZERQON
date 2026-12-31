package browserauth

// Credentialed login (part of the login agent): drives a real browser to
// submit a SIMPLE form login with the operator's own test credentials against
// an authorized target, then harvests the resulting session the same way
// manual capture does (cookies scoped to the target host; the IdP's own
// cookies are never carried).
//
// When the page is NOT a simple username/password form - sign-in is through a
// third-party identity provider, or there is no password field (SSO, OAuth,
// 2FA, CAPTCHA) - it does not try to automate a flow that needs the operator.
// It returns ErrNeedsManual so the caller falls back to the manual
// browser-capture flow (Manager.Start), where the operator logs in by hand.

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/chromedp/cdproto/network"
	"github.com/chromedp/chromedp"

	"github.com/BakitGumana/zerqon/internal/modules/vuln"
)

// ErrNeedsManual means the login page is not a simple form login and must be
// completed by hand; the caller should fall back to manual browser capture.
var ErrNeedsManual = errors.New("browserauth: not a simple form login - use manual capture")

// FormFields names the login fields on a page. It mirrors the login-form
// analyzer's result without coupling this package to the model layer.
type FormFields struct {
	SimpleForm       bool
	UsernameSelector string
	PasswordSelector string
	SubmitSelector   string
	Reason           string
}

// FormAnalyzer identifies the login fields on a page's DOM. The web layer
// satisfies it with the LLM login-form analyzer. A nil analyzer is allowed
// only when the caller supplies explicit selectors.
type FormAnalyzer interface {
	AnalyzeLoginForm(ctx context.Context, pageURL, formDOM string) (*FormFields, error)
}

// CredLoginOptions configures one credentialed login.
type CredLoginOptions struct {
	Target   string // the host being scanned; cookies are scoped to it
	LoginURL string // the page holding the login form (defaults to Target)
	Username string
	Password string

	// Analyzer, when set, names the form fields from the live DOM. The
	// explicit selectors below override it and let the login run with no
	// model. When neither names the fields, the login cannot proceed.
	Analyzer         FormAnalyzer
	UsernameSelector string
	PasswordSelector string
	SubmitSelector   string
}

// credLoginBoot is how long the browser has to appear; credLoginSettle is how
// long we wait after submitting for the login to land and set its cookie.
const (
	credLoginSettle = 8 * time.Second
	credLoginPoll   = 1 * time.Second
)

// reduceFormDOMJS extracts a compact DOM of the page's forms and inputs, so
// the analyzer sees the login fields without the whole page.
const reduceFormDOMJS = `(() => {
  const parts = [];
  for (const f of document.querySelectorAll('form')) parts.push(f.outerHTML);
  if (!parts.length) {
    for (const el of document.querySelectorAll('input,button,a[href]')) parts.push(el.outerHTML);
  }
  return parts.join('\n').slice(0, 20000);
})()`

// CredentialedLogin opens a browser, submits the login form with the supplied
// credentials, and returns the harvested session. It returns ErrNeedsManual
// when the page is not a simple form login and the caller must fall back to
// manual capture.
func CredentialedLogin(ctx context.Context, opts CredLoginOptions) (Result, error) {
	if strings.TrimSpace(opts.Username) == "" || strings.TrimSpace(opts.Password) == "" {
		return Result{}, fmt.Errorf("credentialed login needs a username and a password")
	}
	host, err := hostOf(opts.Target)
	if err != nil {
		return Result{}, fmt.Errorf("bad target: %w", err)
	}
	loginURL := strings.TrimSpace(opts.LoginURL)
	if loginURL == "" {
		loginURL = opts.Target
	}
	// A bare host (no scheme) reaches chromedp.Navigate as "app.example.com"
	// and fails; the auto-relogin reauther always passes a scheme-less host as
	// Target. Normalize to an absolute URL before navigating.
	loginURL = withScheme(loginURL)
	execPath, ok := vuln.BrowserPath()
	if !ok {
		return Result{}, fmt.Errorf("no Chrome/Edge installed - credentialed login needs a real browser")
	}

	allocCtx, allocCancel := chromedp.NewExecAllocator(ctx, allocatorOptions(execPath)...)
	defer allocCancel()
	runCtx, runCancel := chromedp.NewContext(allocCtx)
	defer runCancel()

	// Boot the browser with one synchronous call before anything else.
	if _, berr := chromedp.Run[int](runCtx, chromedp.Evaluate[int]("1")); berr != nil {
		return Result{}, fmt.Errorf("browser failed to start: %w", berr)
	}
	if _, nerr := chromedp.Run[chromedp.Void](runCtx, chromedp.Navigate(loginURL)); nerr != nil {
		return Result{}, fmt.Errorf("could not open the login page: %w", nerr)
	}

	userSel, passSel, submitSel, rerr := resolveLoginSelectors(ctx, runCtx, loginURL, opts)
	if rerr != nil {
		return Result{}, rerr
	}

	// Fill and submit. A missing submit selector falls back to pressing Enter
	// in the password field, which submits most forms.
	steps := []chromedp.Action[chromedp.Void]{
		chromedp.WaitVisible(userSel),
		chromedp.SendKeys(userSel, opts.Username),
		chromedp.SendKeys(passSel, opts.Password),
	}
	if submitSel != "" {
		steps = append(steps, chromedp.Click(submitSel))
	} else {
		steps = append(steps, chromedp.SendKeys(passSel, "\r"))
	}
	if ferr := chromedp.Do(runCtx, steps...); ferr != nil {
		return Result{}, fmt.Errorf("could not fill the login form: %w", ferr)
	}

	// Wait for the login to land and set its session cookie.
	mine := waitForSessionCookies(runCtx, host)
	if len(mine) == 0 {
		return Result{}, fmt.Errorf(
			"login submitted but no session cookie appeared for %s - the credentials may be wrong, or the site keeps its session outside cookies (try manual capture)", host)
	}
	ua, _ := chromedp.Run[string](runCtx, chromedp.Evaluate[string]("navigator.userAgent"))
	return Result{
		CookieHeader: headerOf(mine),
		UA:           strings.TrimSpace(ua),
		Host:         host,
		CookieNames:  namesOf(mine),
	}, nil
}

// resolveLoginSelectors returns the username, password and submit selectors,
// from the operator's explicit selectors when given, otherwise from the
// analyzer over the live form DOM. It returns ErrNeedsManual when the analyzer
// reports the page is not a simple form login.
func resolveLoginSelectors(ctx context.Context, runCtx context.Context, loginURL string, opts CredLoginOptions) (user, pass, submit string, err error) {
	if opts.UsernameSelector != "" && opts.PasswordSelector != "" {
		return opts.UsernameSelector, opts.PasswordSelector, opts.SubmitSelector, nil
	}
	if opts.Analyzer == nil {
		return "", "", "", fmt.Errorf("no login-form analyzer and no explicit field selectors")
	}
	dom, derr := chromedp.Run[string](runCtx, chromedp.Evaluate[string](reduceFormDOMJS))
	if derr != nil {
		return "", "", "", fmt.Errorf("could not read the login page: %w", derr)
	}
	ff, aerr := opts.Analyzer.AnalyzeLoginForm(ctx, loginURL, dom)
	if aerr != nil {
		return "", "", "", aerr
	}
	if ff == nil || !ff.SimpleForm || ff.UsernameSelector == "" || ff.PasswordSelector == "" {
		return "", "", "", ErrNeedsManual
	}
	return ff.UsernameSelector, ff.PasswordSelector, ff.SubmitSelector, nil
}

// waitForSessionCookies polls the browser until cookies scoped to host appear
// or the settle window elapses.
func waitForSessionCookies(runCtx context.Context, host string) []*network.Cookie {
	deadline := time.Now().Add(credLoginSettle)
	for {
		cookies, err := currentCookies(runCtx)
		if err == nil {
			if mine := FilterCookies(cookies, host); len(mine) > 0 {
				return mine
			}
		}
		if time.Now().After(deadline) {
			return nil
		}
		if derr := chromedp.Do(runCtx, chromedp.Sleep(credLoginPoll)); derr != nil {
			return nil
		}
	}
}

// Package loginagent builds the credentialed-login recovery shared by every
// retest surface (the console, the MCP tool, the CLI). Given the operator's
// stored credentials and the browser driver, it returns an evidence.ReloginFunc
// that mints a fresh session for a host, so a retest whose captured login has
// expired can run again authenticated. It never decides a verdict; it only
// produces a session.
package loginagent

import (
	"context"
	"strings"

	"github.com/BakitGumana/zerqon/internal/analyst"
	"github.com/BakitGumana/zerqon/internal/auth"
	"github.com/BakitGumana/zerqon/internal/browserauth"
	"github.com/BakitGumana/zerqon/internal/evidence"
)

// FormAnalyzer adapts the analyst's login-form analyzer to the browser
// driver's interface, keeping browserauth free of the model layer. A nil
// analyzer is fine - the driver then needs the stored credential's selectors.
func FormAnalyzer(a *analyst.Analyzer) browserauth.FormAnalyzer {
	if a == nil {
		return nil
	}
	return formAnalyzer{a: a}
}

type formAnalyzer struct{ a *analyst.Analyzer }

func (f formAnalyzer) AnalyzeLoginForm(ctx context.Context, pageURL, formDOM string) (*browserauth.FormFields, error) {
	lf, err := f.a.AnalyzeLoginForm(ctx, pageURL, formDOM)
	if err != nil {
		return nil, err
	}
	return &browserauth.FormFields{
		SimpleForm:       lf.SimpleForm,
		UsernameSelector: lf.UsernameSelector,
		PasswordSelector: lf.PasswordSelector,
		SubmitSelector:   lf.SubmitSelector,
		Reason:           lf.Reason,
	}, nil
}

// Deps are what a relogin needs: the sealed credential store, an optional
// session store to save the fresh session for reuse, and an optional form
// analyzer.
type Deps struct {
	Credentials *auth.CredentialStore
	Sessions    *auth.SessionStore       // optional: persist the minted session
	Analyzer    browserauth.FormAnalyzer // optional: read the form with the model
}

// Relogin returns the callback. It is a no-op (returns "", nil) when no
// credential store is wired or the host has no stored credential, so the
// retest simply stays inconclusive rather than failing.
func (d Deps) Relogin() evidence.ReloginFunc {
	return func(ctx context.Context, host string) (string, error) {
		if d.Credentials == nil {
			return "", nil
		}
		cred, err := d.Credentials.GetLogin(ctx, host)
		if err != nil || cred == nil {
			return "", err
		}
		res, lerr := browserauth.CredentialedLogin(ctx, browserauth.CredLoginOptions{
			Target: host, LoginURL: cred.LoginURL,
			Username: cred.Username, Password: cred.Password,
			Analyzer:         d.Analyzer,
			UsernameSelector: cred.UsernameSelector,
			PasswordSelector: cred.PasswordSelector,
			SubmitSelector:   cred.SubmitSelector,
		})
		if lerr != nil {
			return "", lerr
		}
		if d.Sessions != nil {
			_, _ = d.Sessions.Save(ctx, &auth.SessionRecord{
				Host: res.Host, Source: auth.SessionSourceCredentialed,
				Cookie: res.CookieHeader, UA: res.UA,
			})
		}
		return strings.TrimSpace(res.CookieHeader), nil
	}
}

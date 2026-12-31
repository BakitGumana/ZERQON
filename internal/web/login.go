package web

// The login agent's web wiring: the operator's own test credentials for
// authorized targets, and an operator-initiated credentialed login that drives
// a real browser to mint a fresh session for scanning and retest.
//
// Authorization model (unchanged from the rest of the tool): the operator runs
// ZERQON against targets they own and authorized, and supplies their own test
// credentials. These endpoints perform an active login, so they are only ever
// operator-initiated; nothing here logs in on its own.
//
// Credentials persist sealed at rest (engine.secrets, same master key as every
// other secret). The resulting session is saved to the existing session store
// and handed to runs exactly like a manually captured one.

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"time"

	"github.com/BakitGumana/zerqon/internal/analyst"
	"github.com/BakitGumana/zerqon/internal/auth"
	"github.com/BakitGumana/zerqon/internal/browserauth"
	"github.com/BakitGumana/zerqon/internal/llm"
)

// credStore lazily builds the sealed credential store over the engine's
// secrets. nil when the autonomous engine (PostgreSQL) is not wired. Tests
// inject s.cred directly.
func (s *Server) credStore() *auth.CredentialStore {
	s.credOnce.Do(func() {
		if s.cred != nil {
			return
		}
		deps := s.v2()
		if deps == nil || deps.Secrets == nil {
			return
		}
		s.cred = auth.NewCredentialStore(deps.Secrets)
	})
	return s.cred
}

// loginFormAnalyzer adapts the analyst's login-form analyzer to the browser
// driver's FormAnalyzer interface, keeping browserauth free of the model layer.
type loginFormAnalyzer struct{ a *analyst.Analyzer }

func (l loginFormAnalyzer) AnalyzeLoginForm(ctx context.Context, pageURL, formDOM string) (*browserauth.FormFields, error) {
	lf, err := l.a.AnalyzeLoginForm(ctx, pageURL, formDOM)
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

// loginAnalyzer builds the advisory analyzer used to read a login form. It
// returns nil (no error) when no AI is configured, so the driver can still run
// with operator-supplied selectors.
func (s *Server) loginAnalyzer() (browserauth.FormAnalyzer, error) {
	cfg, err := llm.Resolve()
	if err != nil {
		return nil, nil // misconfigured AI: fall back to explicit selectors
	}
	client, chain, err := s.advisoryClient(cfg)
	if err != nil || client == nil {
		return nil, nil
	}
	var a *analyst.Analyzer
	if chain {
		a, err = analyst.New(s.Store, client, cfg)
	} else {
		a, err = analyst.NewFromConfig(s.Store, cfg)
	}
	if err != nil {
		return nil, err
	}
	return loginFormAnalyzer{a: a}, nil
}

func (s *Server) registerLogins(mux *http.ServeMux) {
	mux.HandleFunc("GET /api/logins", s.listLogins)
	mux.HandleFunc("POST /api/logins", s.saveLogin)
	mux.HandleFunc("DELETE /api/logins/{host}", s.deleteLogin)
	mux.HandleFunc("POST /api/logins/attempt", s.attemptLogin)
}

func (s *Server) listLogins(w http.ResponseWriter, r *http.Request) {
	cs := s.credStore()
	if cs == nil {
		writeErr(w, http.StatusServiceUnavailable, "stored logins need the autonomous engine (PostgreSQL)")
		return
	}
	rows, err := cs.ListLogins(r.Context())
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"logins": rows})
}

func (s *Server) saveLogin(w http.ResponseWriter, r *http.Request) {
	cs := s.credStore()
	if cs == nil {
		writeErr(w, http.StatusServiceUnavailable, "stored logins need the autonomous engine (PostgreSQL)")
		return
	}
	var body auth.LoginCredential
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<20)).Decode(&body); err != nil {
		writeErr(w, http.StatusBadRequest, "invalid JSON: "+err.Error())
		return
	}
	sum, err := cs.PutLogin(r.Context(), &body)
	if err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	writeJSON(w, http.StatusCreated, sum)
}

func (s *Server) deleteLogin(w http.ResponseWriter, r *http.Request) {
	cs := s.credStore()
	if cs == nil {
		writeErr(w, http.StatusServiceUnavailable, "stored logins need the autonomous engine (PostgreSQL)")
		return
	}
	host := r.PathValue("host")
	if err := cs.DeleteLogin(r.Context(), host); err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{"deleted": host})
}

// attemptLoginBody is the credentialed-login request.
type attemptLoginBody struct {
	Target           string `json:"target"`
	LoginURL         string `json:"login_url"`
	Username         string `json:"username"`
	Password         string `json:"password"`
	UsernameSelector string `json:"username_selector"`
	PasswordSelector string `json:"password_selector"`
	SubmitSelector   string `json:"submit_selector"`
	Save             bool   `json:"save"` // persist the credentials for re-login
}

// attemptLogin runs a credentialed login now: it drives a real browser to
// submit the login form and saves the resulting session. When no credentials
// are in the body it falls back to the stored credential for the target. When
// the page is not a simple form login it answers 409 with needs_manual=true so
// the console starts the manual browser-capture flow instead.
func (s *Server) attemptLogin(w http.ResponseWriter, r *http.Request) {
	var body attemptLoginBody
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<20)).Decode(&body); err != nil {
		writeErr(w, http.StatusBadRequest, "invalid JSON: "+err.Error())
		return
	}
	if body.Target == "" {
		writeErr(w, http.StatusBadRequest, "target is required")
		return
	}

	// Fall back to a stored credential when the body carries none.
	if body.Username == "" && body.Password == "" {
		if cs := s.credStore(); cs != nil {
			if cred, err := cs.GetLogin(r.Context(), body.Target); err == nil && cred != nil {
				body.Username, body.Password = cred.Username, cred.Password
				if body.LoginURL == "" {
					body.LoginURL = cred.LoginURL
				}
				if body.UsernameSelector == "" {
					body.UsernameSelector, body.PasswordSelector, body.SubmitSelector =
						cred.UsernameSelector, cred.PasswordSelector, cred.SubmitSelector
				}
			}
		}
	}
	if body.Username == "" || body.Password == "" {
		writeErr(w, http.StatusBadRequest, "username and password are required (or save them first for this target)")
		return
	}

	analyzer, aerr := s.loginAnalyzer()
	if aerr != nil {
		writeErr(w, http.StatusBadRequest, aerr.Error())
		return
	}
	// With no analyzer and no explicit selectors there is nothing to drive.
	if analyzer == nil && (body.UsernameSelector == "" || body.PasswordSelector == "") {
		writeErr(w, http.StatusConflict, "no AI is configured to read the login form - add the field selectors, or configure Local AI")
		return
	}

	ctx, cancel := context.WithTimeout(r.Context(), 90*time.Second)
	defer cancel()
	res, err := browserauth.CredentialedLogin(ctx, browserauth.CredLoginOptions{
		Target: body.Target, LoginURL: body.LoginURL,
		Username: body.Username, Password: body.Password,
		Analyzer:         analyzer,
		UsernameSelector: body.UsernameSelector,
		PasswordSelector: body.PasswordSelector,
		SubmitSelector:   body.SubmitSelector,
	})
	if errors.Is(err, browserauth.ErrNeedsManual) {
		writeJSON(w, http.StatusConflict, map[string]any{
			"needs_manual": true,
			"message":      "this target does not use a simple form login - use the browser capture flow to log in by hand",
		})
		return
	}
	if err != nil {
		writeErr(w, http.StatusBadGateway, err.Error())
		return
	}

	// Save the minted session so runs can use it like any captured login.
	st := s.sessionStore()
	if st == nil {
		writeErr(w, http.StatusServiceUnavailable, "session store unavailable")
		return
	}
	rec, serr := st.Save(ctx, &auth.SessionRecord{
		Host:   res.Host,
		Source: auth.SessionSourceCredentialed,
		Cookie: res.CookieHeader,
		UA:     res.UA,
	})
	if serr != nil {
		writeErr(w, http.StatusInternalServerError, serr.Error())
		return
	}

	// Optionally persist the credentials for an unattended re-login later.
	if body.Save {
		if cs := s.credStore(); cs != nil {
			_, _ = cs.PutLogin(ctx, &auth.LoginCredential{
				Host: res.Host, LoginURL: body.LoginURL,
				Username: body.Username, Password: body.Password,
				UsernameSelector: body.UsernameSelector,
				PasswordSelector: body.PasswordSelector,
				SubmitSelector:   body.SubmitSelector,
			})
		}
	}

	summary := rec.Summary()
	writeJSON(w, http.StatusOK, map[string]any{
		"session":      summary,
		"cookie_names": res.CookieNames,
		"host":         res.Host,
	})
}

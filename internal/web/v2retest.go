package web

// The retest route (B4): re-run a v2 finding's own captured exchange and
// apply the honest lifecycle (still_reproducible | fixed | cannot_confirm).
// The check is the finding's OWN evidence: the verbatim request re-sent, the
// verbatim quote re-checked against the NEW response.

import (
	"context"
	"net/http"
	"strings"
	"time"

	"github.com/BakitGumana/zerqon/internal/analyst"
	"github.com/BakitGumana/zerqon/internal/auth"
	"github.com/BakitGumana/zerqon/internal/browserauth"
	"github.com/BakitGumana/zerqon/internal/evidence"
	"github.com/BakitGumana/zerqon/internal/llm"
)

func (s *Server) registerV2Retest(mux *http.ServeMux) {
	mux.HandleFunc("POST /api/v2/findings/{id}/retest", s.v2RetestFinding)
}

func (s *Server) v2RetestFinding(w http.ResponseWriter, r *http.Request) {
	deps := s.v2()
	if deps == nil || deps.Evidence == nil || deps.Traffic == nil {
		s.v2Unavailable(w)
		return
	}
	findingID := strings.TrimSpace(r.PathValue("id"))
	if findingID == "" {
		writeErr(w, http.StatusBadRequest, "finding id required")
		return
	}
	v := evidence.NewVerifier(deps.Evidence, deps.Traffic, deps.Graph)
	// The timeout allows for one credentialed re-login (a real browser) when
	// the first retest proves nothing because the captured login expired.
	ctx, cancel := context.WithTimeout(r.Context(), 150*time.Second)
	defer cancel()
	outcome, reason, reloggedIn, err := v.RetestFindingAuto(ctx, findingID, s.retestRelogin())
	if err != nil {
		writeErr(w, http.StatusConflict, err.Error())
		return
	}
	// Read back the finding so the operator sees the post-retest state.
	f, ferr := deps.Evidence.GetFinding(ctx, findingID)
	if ferr != nil {
		writeJSON(w, http.StatusOK, map[string]string{"outcome": string(outcome), "reason": reason})
		return
	}
	body := map[string]any{
		"outcome":     string(outcome),
		"reason":      reason,
		"finding":     f,
		"relogged_in": reloggedIn,
	}
	// Retest advisor: only an inconclusive result needs human guidance, and
	// only when AI is configured. Best-effort - advice never blocks or fails
	// the retest, and the program's outcome is already decided above.
	if outcome == evidence.RetestCannotConfirm {
		if advice := s.retestAdvice(ctx, findingID, reason); advice != nil {
			body["advice"] = advice
		}
	}
	writeJSON(w, http.StatusOK, body)
}

// retestRelogin wires the credentialed login agent to the retest's expired-
// login recovery: given a host with a stored credential, it mints a fresh
// session with the real browser and returns its Cookie header, so the retest
// can run again authenticated. It returns ("", nil) when nothing is stored for
// the host - the retest then simply stays inconclusive. The fresh session is
// also saved so other runs can reuse it.
func (s *Server) retestRelogin() evidence.ReloginFunc {
	return func(ctx context.Context, host string) (string, error) {
		cs := s.credStore()
		if cs == nil {
			return "", nil
		}
		cred, err := cs.GetLogin(ctx, host)
		if err != nil || cred == nil {
			return "", err
		}
		analyzer, _ := s.loginAnalyzer()
		res, lerr := browserauth.CredentialedLogin(ctx, browserauth.CredLoginOptions{
			Target: host, LoginURL: cred.LoginURL,
			Username: cred.Username, Password: cred.Password,
			Analyzer:         analyzer,
			UsernameSelector: cred.UsernameSelector,
			PasswordSelector: cred.PasswordSelector,
			SubmitSelector:   cred.SubmitSelector,
		})
		if lerr != nil {
			return "", lerr
		}
		if st := s.sessionStore(); st != nil {
			_, _ = st.Save(ctx, &auth.SessionRecord{
				Host: res.Host, Source: auth.SessionSourceCredentialed,
				Cookie: res.CookieHeader, UA: res.UA,
			})
		}
		return res.CookieHeader, nil
	}
}

// retestAdvice runs the advisory retest advisor for an inconclusive retest.
// It returns nil when AI is off, the review feature is disabled, or the model
// fails - the caller then simply omits the advice.
func (s *Server) retestAdvice(ctx context.Context, findingID, reason string) *analyst.RetestAdvice {
	deps := s.v2()
	if deps == nil || deps.Evidence == nil {
		return nil
	}
	cfg, err := llm.Resolve()
	if err != nil {
		return nil
	}
	client, chain, err := s.advisoryClient(cfg)
	if err != nil || client == nil {
		return nil
	}
	if !chain && !cfg.Features.Triage {
		return nil
	}
	f, err := deps.Evidence.GetFinding(ctx, findingID)
	if err != nil {
		return nil
	}
	rows, err := deps.Evidence.ListEvidence(ctx, findingID)
	if err != nil {
		return nil
	}
	var a *analyst.Analyzer
	if chain {
		a, err = analyst.New(s.Store, client, cfg)
	} else {
		a, err = analyst.NewFromConfig(s.Store, cfg)
	}
	if err != nil {
		return nil
	}
	a.Evidence = deps.Evidence
	advCtx, cancel := context.WithTimeout(ctx, 60*time.Second)
	defer cancel()
	advice, err := a.AdviseRetest(advCtx, f, rows, reason)
	if err != nil {
		return nil
	}
	return advice
}

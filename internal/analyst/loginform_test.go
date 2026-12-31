package analyst

import (
	"context"
	"strings"
	"testing"

	"github.com/BakitGumana/zerqon/internal/llm"
)

func loginAnalyzer(t *testing.T, fc *fakeClient) *Analyzer {
	t.Helper()
	a, err := New(testStore(t), fc, llm.DefaultConfig())
	if err != nil {
		t.Fatalf("new analyzer: %v", err)
	}
	return a
}

func TestAnalyzeLoginFormIdentifiesSimpleForm(t *testing.T) {
	fc := &fakeClient{model: "login-model", reply: `{
  "simple_form": true,
  "username_selector": "#email",
  "password_selector": "#password",
  "submit_selector": "button[type=submit]",
  "reason": "a standard email/password form"
}`}
	a := loginAnalyzer(t, fc)
	lf, err := a.AnalyzeLoginForm(context.Background(), "https://t.example/login",
		`<form><input id="email" name="email"><input id="password" type="password"><button type="submit">Log in</button></form>`)
	if err != nil {
		t.Fatalf("AnalyzeLoginForm: %v", err)
	}
	if !lf.SimpleForm || lf.UsernameSelector != "#email" || lf.PasswordSelector != "#password" || lf.SubmitSelector != "button[type=submit]" {
		t.Fatalf("form: %+v", lf)
	}
	if lf.Model != "login-model" || lf.PromptVersion != LoginFormPromptVersion {
		t.Fatalf("provenance: %+v", lf)
	}
	// The page URL and DOM both reach the model.
	if !strings.Contains(fc.lastUsr, "https://t.example/login") || !strings.Contains(fc.lastUsr, `type="password"`) {
		t.Fatalf("case file missing inputs: %s", fc.lastUsr)
	}
}

func TestAnalyzeLoginFormDetectsSSO(t *testing.T) {
	fc := &fakeClient{model: "m", reply: `{
  "simple_form": false,
  "username_selector": "",
  "password_selector": "",
  "submit_selector": "",
  "reason": "sign-in is through Google only"
}`}
	a := loginAnalyzer(t, fc)
	lf, err := a.AnalyzeLoginForm(context.Background(), "https://t.example/login",
		`<a href="/oauth/google">Sign in with Google</a>`)
	if err != nil {
		t.Fatalf("AnalyzeLoginForm: %v", err)
	}
	if lf.SimpleForm {
		t.Fatalf("SSO page must not be a simple form: %+v", lf)
	}
}

func TestAnalyzeLoginFormFailsClosedOnHalfForm(t *testing.T) {
	// The model claims a simple form but omits the password selector: we must
	// downgrade to not-simple so the driver never submits a half-identified
	// form, and instead falls back to manual capture.
	fc := &fakeClient{model: "m", reply: `{
  "simple_form": true,
  "username_selector": "#email",
  "password_selector": "",
  "submit_selector": "button",
  "reason": "looked like a form"
}`}
	a := loginAnalyzer(t, fc)
	lf, err := a.AnalyzeLoginForm(context.Background(), "https://t.example/login", `<form>...</form>`)
	if err != nil {
		t.Fatalf("AnalyzeLoginForm: %v", err)
	}
	if lf.SimpleForm {
		t.Fatalf("a form missing the password selector must not be treated as simple: %+v", lf)
	}
	if lf.Reason == "" {
		t.Fatalf("a downgraded form should carry a reason")
	}
}

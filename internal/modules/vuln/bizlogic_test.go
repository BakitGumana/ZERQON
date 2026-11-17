package vuln

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

// TestBizLogicNegativeAccepted: a commerce form that accepts a negative
// quantity with success markers is flagged.
func TestBizLogicNegativeAccepted(t *testing.T) {
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodPost {
			r.ParseForm()
			if r.FormValue("qty") == "-1" {
				fmt.Fprint(w, "<html><body>order placed successfully, thank you!</body></html>")
				return
			}
			fmt.Fprint(w, "<html><body>order placed successfully, thank you!</body></html>")
			return
		}
		fmt.Fprint(w, `<html><body><form method="post" action="/checkout"><input name="item"><input name="qty"></form></body></html>`)
	}))
	defer ts.Close()

	mc, rec := vulnHarness(t, ts.URL)
	mc.Shared.AddForm(ts.URL+"/checkout", "item", "qty")
	if err := (BizLogic{}).Run(context.Background(), mc); err != nil {
		t.Fatal(err)
	}
	got := rec.all()
	if len(got) != 1 {
		t.Fatalf("expected 1 biz-logic finding, got %d", len(got))
	}
	if !strings.Contains(got[0].Title, "negative") {
		t.Errorf("title = %q", got[0].Title)
	}
}

// TestBizLogicNegativeRejected: a server that validates numeric input
// (rejection text present) is not flagged.
func TestBizLogicNegativeRejected(t *testing.T) {
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodPost {
			r.ParseForm()
			if strings.HasPrefix(r.FormValue("qty"), "-") {
				fmt.Fprint(w, "<html><body>error: quantity must be positive</body></html>")
				return
			}
			fmt.Fprint(w, "<html><body>order placed successfully, thank you!</body></html>")
			return
		}
		fmt.Fprint(w, `<html><body><form method="post" action="/checkout"><input name="item"><input name="qty"></form></body></html>`)
	}))
	defer ts.Close()

	mc, rec := vulnHarness(t, ts.URL)
	mc.Shared.AddForm(ts.URL+"/checkout", "item", "qty")
	if err := (BizLogic{}).Run(context.Background(), mc); err != nil {
		t.Fatal(err)
	}
	if got := rec.all(); len(got) != 0 {
		t.Fatalf("validated server must not be flagged, got %d findings", len(got))
	}
}

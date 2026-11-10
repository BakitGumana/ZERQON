package doh

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestLookupTXTAndMX(t *testing.T) {
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Query().Get("name") == "_dmarc.myshop.com" {
			_ = json.NewEncoder(w).Encode(response{Status: 0, Answer: []answer{
				{Name: "_dmarc.myshop.com.", Type: typeTXT, Data: `"v=DMARC1; p=reject"`},
			}})
			return
		}
		if r.URL.Query().Get("type") == "15" {
			_ = json.NewEncoder(w).Encode(response{Status: 0, Answer: []answer{
				{Name: "myshop.com.", Type: typeMX, Data: "10 mail.myshop.com."},
			}})
			return
		}
		_ = json.NewEncoder(w).Encode(response{Status: 3}) // NXDOMAIN
	}))
	defer ts.Close()

	c := New(ts.URL)
	txts, err := c.LookupTXT(context.Background(), "_dmarc.myshop.com")
	if err != nil {
		t.Fatal(err)
	}
	if len(txts) != 1 || !strings.HasPrefix(txts[0], "v=DMARC1") {
		t.Errorf("txt=%q", txts)
	}
	mx, err := c.LookupMX(context.Background(), "myshop.com")
	if err != nil {
		t.Fatal(err)
	}
	if len(mx) != 1 || mx[0].Host != "mail.myshop.com" || mx[0].Pref != 10 {
		t.Errorf("mx=%+v", mx)
	}
}

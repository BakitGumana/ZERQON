package vuln

// v4 E1 (register partial-7 "graphql_deep"): batching + alias amplification
// tests. The simulated endpoint answers introspection (so the module treats
// it as live) and its behavior under batch/alias probes decides the findings.

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func graphqlBody(rec *recorder) map[string]bool {
	out := map[string]bool{}
	for _, f := range rec.all() {
		for _, ev := range f.Evidence {
			if ev.Kind == "request" && ev.Metadata != nil {
				if k := ev.Metadata["kind"]; k != "" {
					out[k] = true
				}
			}
		}
	}
	return out
}

func TestGraphQLDeepBatchingAndAliases(t *testing.T) {
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body := readAll(r)
		w.Header().Set("Content-Type", "application/json")
		// batch form: array in -> array out (2 results)
		if strings.HasPrefix(strings.TrimSpace(body), "[") {
			_, _ = w.Write([]byte(`[{"data":{"__typename":"Query"}},{"data":{"__typename":"Query"}}]`))
			return
		}
		// alias form: 50 aliases resolved
		if strings.Count(body, ": __typename") >= 50 || strings.Count(body, "a") >= 50 && strings.Contains(body, "__typename") {
			var sb strings.Builder
			sb.WriteString(`{"data":{`)
			for i := 0; i < 50; i++ {
				if i > 0 {
					sb.WriteString(",")
				}
				fmt.Fprintf(&sb, `"a%d":"Query"`, i)
			}
			sb.WriteString(`}}`)
			_, _ = w.Write([]byte(sb.String()))
			return
		}
		_, _ = w.Write([]byte(`{"data":{"__schema":{"queryType":{"name":"Query"}},"__typename":"Query"}}`))
	}))
	defer ts.Close()

	mc, rec := vulnHarness(t, ts.URL)
	if err := (GraphQL{}).Run(context.Background(), mc); err != nil {
		t.Fatal(err)
	}
	kinds := graphqlBody(rec)
	if !kinds["graphql-batching"] {
		t.Fatalf("graphql-batching finding missing: %v", kinds)
	}
	if !kinds["graphql-alias-amplification"] {
		t.Fatalf("graphql-alias-amplification finding missing: %v", kinds)
	}
	if !kinds["graphql-introspection"] {
		t.Fatalf("introspection finding missing (live endpoint): %v", kinds)
	}
}

func TestGraphQLDeepHardenedServerClean(t *testing.T) {
	// a hardened server: rejects batch arrays with one error object, blocks
	// 50-alias documents, introspection disabled
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body := readAll(r)
		w.Header().Set("Content-Type", "application/json")
		if strings.HasPrefix(strings.TrimSpace(body), "[") {
			_, _ = w.Write([]byte(`{"errors":[{"message":"batching disabled"}]}`))
			return
		}
		if strings.Count(body, ":") >= 50 {
			_, _ = w.Write([]byte(`{"errors":[{"message":"query too complex"}]}`))
			return
		}
		_, _ = w.Write([]byte(`{"errors":[{"message":"introspection disabled"}],"data":{}}`))
	}))
	defer ts.Close()

	mc, rec := vulnHarness(t, ts.URL)
	if err := (GraphQL{}).Run(context.Background(), mc); err != nil {
		t.Fatal(err)
	}
	kinds := graphqlBody(rec)
	for _, k := range []string{"graphql-batching", "graphql-alias-amplification", "graphql-introspection"} {
		if kinds[k] {
			t.Fatalf("hardened server must not produce %s", k)
		}
	}
}

// readAll drains the request body (helper for the fake endpoints).
func readAll(r *http.Request) string {
	if r.Body == nil {
		return ""
	}
	buf := make([]byte, 1<<16)
	n, _ := r.Body.Read(buf)
	return string(buf[:n])
}

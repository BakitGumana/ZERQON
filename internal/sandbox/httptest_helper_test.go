package sandbox

import (
	"net/http/httptest"
	"testing"

	"github.com/IloveSinigang666/zerqon/internal/policy"
)

func startRunner(t *testing.T, backend Backend, token string) *httptest.Server {
	t.Helper()
	srv := httptest.NewServer(ServeExec(backend, token))
	t.Cleanup(srv.Close)
	return srv
}

func policyRequest(tool, url string) *policy.Request {
	return &policy.Request{
		TaskID: "t1", IntentID: "i1",
		Call: &policy.Call{Tool: tool, URL: url},
	}
}

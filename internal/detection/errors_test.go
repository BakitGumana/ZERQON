package detection

import (
	"strings"
	"testing"
)

func TestFingerprintDBError(t *testing.T) {
	cases := []struct {
		body   string
		engine string
	}{
		{"<html><body>Warning: mysql_fetch_array() expects parameter 1</body></html>", "mysql"},
		{"You have an error in your SQL syntax; check the manual for the right syntax near ''''", "mysql"},
		{"PG::SyntaxError: ERROR:  syntax error at or near \"'\"", "postgres"},
		{"Unclosed quotation mark after the character string ' admin --", "mssql"},
		{"Fatal error: Uncaught PDOException: SQLSTATE[42000]: Syntax error", "sql-generic"},
		{"sqlite3.OperationalError: no such column: q", "sqlite"},
		{"ORA-00933: SQL command not properly ended", "oracle"},
		{"MongoError: query failed at some.deep.stack", "mongo"},
	}
	for _, c := range cases {
		got := FingerprintDBError(c.body)
		if got == nil {
			t.Errorf("no fingerprint for %q", c.engine)
			continue
		}
		if got.Engine != c.engine {
			t.Errorf("engine = %q, want %q (snippet %q)", got.Engine, c.engine, got.Snippet)
		}
		if got.Snippet == "" {
			t.Errorf("empty snippet for %q", c.engine)
		}
	}
	// a clean page must not fingerprint
	if got := FingerprintDBError("<html><body><h1>Welcome to the store</h1></body></html>"); got != nil {
		t.Errorf("clean page fingerprinted as %v", got)
	}
}

func TestFingerprintDebugPage(t *testing.T) {
	cases := map[string]string{
		"<html>Django Version: 4.2<br>Traceback</html>":                      "django",
		"<pre>Werkzeug Debugger</pre>":                                       "flask/werkzeug",
		"Server Error in '/' Application.<br>Stack Trace:":                   "asp.net",
		"java.lang.NullPointerException at com.app.Service(Service.java:42)": "java",
	}
	for body, want := range cases {
		if got := FingerprintDebugPage(body); got != want {
			t.Errorf("FingerprintDebugPage = %q, want %q", got, want)
		}
	}
	if got := FingerprintDebugPage("<html>plain page</html>"); got != "" {
		t.Errorf("plain page = %q, want empty", got)
	}
	// snippets must stay single-line and bounded
	got := FingerprintDBError(strings.Repeat("you have an error in your sql syntax ", 40))
	if got != nil && len(got.Snippet) > 200 {
		t.Errorf("snippet too long: %d", len(got.Snippet))
	}
}

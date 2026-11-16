package detection

import (
	"regexp"
	"strings"
)

// Error fingerprinting: reading what the server actually SAID. A response
// that names a database engine's error is a strong signal; the engine
// identity feeds the finding's evidence chain. Replaces the old flat
// substring list so the module can reason per-engine.

// DBError is a fingerprinted database error in a response body.
type DBError struct {
	Engine  string // mysql | postgres | mssql | sqlite | oracle | mongo | sql-generic
	Snippet string // first matching line, trimmed
}

type dbSig struct {
	engine string
	re     *regexp.Regexp
}

// Specific engines first; the generic patterns only fire when no named
// engine matched.
var dbSignatures = []dbSig{
	{"mysql", regexp.MustCompile(`(?i)you have an error in your sql syntax[^<]{0,120}`)},
	{"mysql", regexp.MustCompile(`(?i)warning: mysql[^\n<]{0,100}`)},
	{"mysql", regexp.MustCompile(`(?i)mysqli?_[a-z_]+\(\)[^\n<]{0,80}`)},
	{"mysql", regexp.MustCompile(`(?i)MariaDB server version[^\n<]{0,80}`)},
	{"postgres", regexp.MustCompile(`(?i)pg_query\(\)[^\n<]{0,80}`)},
	{"postgres", regexp.MustCompile(`(?i)PSQLException[^\n<]{0,100}`)},
	{"postgres", regexp.MustCompile(`(?i)syntax error at or near[^\n<]{0,100}`)},
	{"postgres", regexp.MustCompile(`(?i)ERROR:\s+syntax error[^\n<]{0,100}`)},
	{"postgres", regexp.MustCompile(`(?i)unterminated quoted string[^\n<]{0,80}`)},
	{"mssql", regexp.MustCompile(`(?i)unclosed quotation mark after[^\n<]{0,80}`)},
	{"mssql", regexp.MustCompile(`(?i)quoted string not properly terminated[^\n<]{0,80}`)},
	{"mssql", regexp.MustCompile(`(?i)Microsoft OLE DB Provider[^\n<]{0,100}`)},
	{"mssql", regexp.MustCompile(`(?i)ODBC SQL Server Driver[^\n<]{0,100}`)},
	{"mssql", regexp.MustCompile(`(?i)System\.Data\.SqlClient[^\n<]{0,100}`)},
	{"mssql", regexp.MustCompile(`(?i)SQLServer JDBC Driver[^\n<]{0,100}`)},
	{"sqlite", regexp.MustCompile(`(?i)SQLiteException[^\n<]{0,100}`)},
	{"sqlite", regexp.MustCompile(`(?i)sqlite3\.[A-Za-z_]+[^\n<]{0,80}`)},
	{"oracle", regexp.MustCompile(`(?i)ORA-\d{5}[^\n<]{0,80}`)},
	{"mongo", regexp.MustCompile(`(?i)MongoError[^\n<]{0,100}`)},
	{"mongo", regexp.MustCompile(`(?i)SyntaxError.*mongo[^\n<]{0,80}`)},
	{"sql-generic", regexp.MustCompile(`(?i)SQLException[^\n<]{0,100}`)},
	{"sql-generic", regexp.MustCompile(`(?i)PDOException[^\n<]{0,100}`)},
	{"sql-generic", regexp.MustCompile(`(?i)SQLSTATE\[?[0-9A-Z]+\]?[^\n<]{0,80}`)},
	{"sql-generic", regexp.MustCompile(`(?i)SQL syntax[^\n<]{0,100}`)},
	{"sql-generic", regexp.MustCompile(`(?i)error in your SQL[^\n<]{0,100}`)},
}

// FingerprintDBError inspects a response body for database error text and
// returns the engine + the matched snippet, or nil. Only the first line of
// the match is kept so the evidence stays readable.
func FingerprintDBError(body string) *DBError {
	if body == "" {
		return nil
	}
	for _, sig := range dbSignatures {
		m := sig.re.FindString(body)
		if m == "" {
			continue
		}
		line := strings.TrimSpace(m)
		if i := strings.IndexAny(line, "\r\n"); i > 0 {
			line = strings.TrimSpace(line[:i])
		}
		if len(line) > 180 {
			line = line[:180] + "…"
		}
		return &DBError{Engine: sig.engine, Snippet: line}
	}
	return nil
}

// Debug-page fingerprints: framework error pages leak source paths, stack
// traces, and often config. Their presence in a payload (absent in the
// baseline) is itself evidence of a crash path worth reporting.
var debugPages = []struct {
	framework string
	re        *regexp.Regexp
}{
	{"django", regexp.MustCompile(`(?i)Django Version:|django\.core\.handlers`)},
	{"laravel", regexp.MustCompile(`(?i)Whoops[^\n<]{0,60}|laravel\.log|/vendor/laravel/framework`)},
	{"rails", regexp.MustCompile(`(?i)Rails root:|actioncontroller[^\n<]{0,60}|<h1>Action Controller: Exception`)},
	{"flask/werkzeug", regexp.MustCompile(`(?i)Werkzeug Debugger|Traceback \(most recent call last\)`)},
	{"asp.net", regexp.MustCompile(`(?i)Server Error in .{0,40} Application\.|Stack Trace:[^\n<]{0,60}`)},
	{"java", regexp.MustCompile(`(?i)java\.[a-z]+\.[A-Za-z]+Exception[^\n<]{0,80}|at [a-z]+\.[a-zA-Z.]+\([A-Za-z]+\.java:\d+\)`)},
	{"stack-trace", regexp.MustCompile(`(?i)Traceback \(most recent call last\)`)},
}

// FingerprintDebugPage returns the framework/debug-page name when the body
// looks like an exposed error/debug page, else "".
func FingerprintDebugPage(body string) string {
	if body == "" {
		return ""
	}
	for _, d := range debugPages {
		if d.re.MatchString(body) {
			return d.framework
		}
	}
	return ""
}

package storage

import "testing"

func TestRewritePostgresPlaceholders(t *testing.T) {
	got := rewritePostgres(`SELECT * FROM t WHERE a = ? AND b = ?`)
	want := `SELECT * FROM t WHERE a = $1 AND b = $2`
	if got != want {
		t.Fatalf("got %q, want %q", got, want)
	}
}

func TestRewritePostgresIgnoresQuotedQuestionMark(t *testing.T) {
	got := rewritePostgres(`INSERT INTO t (a) SELECT '?' WHERE x = ?`)
	want := `INSERT INTO t (a) SELECT '?' WHERE x = $1`
	if got != want {
		t.Fatalf("got %q, want %q", got, want)
	}
}

func TestRewritePostgresInsertOrIgnore(t *testing.T) {
	got := rewritePostgres(`INSERT OR IGNORE INTO workspaces (id, name) VALUES (?, ?)`)
	want := `INSERT INTO workspaces (id, name) VALUES ($1, $2) ON CONFLICT DO NOTHING`
	if got != want {
		t.Fatalf("got %q, want %q", got, want)
	}
}

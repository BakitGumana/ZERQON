package migrate

import (
	"reflect"
	"testing"
)

func TestSplitStatements(t *testing.T) {
	src := `
-- a comment with ; inside
CREATE TABLE a (id INT);
CREATE TABLE b (note TEXT DEFAULT 'x;y');
/* block ; comment */
INSERT INTO b (note) VALUES ('it''s; fine');
`
	got := SplitStatements(src)
	want := []string{
		"CREATE TABLE a (id INT)",
		"CREATE TABLE b (note TEXT DEFAULT 'x;y')",
		"INSERT INTO b (note) VALUES ('it''s; fine')",
	}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("got %#v, want %#v", got, want)
	}
}

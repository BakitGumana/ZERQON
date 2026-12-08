//go:build postgres

package storage

// G4.1 PG round trip: the chat store over the live engine schema
// (migration 0005). Run against a disposable PostgreSQL database:
//
//	ZERQON_TEST_PG_DSN='postgres://zerqon:zerqon@127.0.0.1:5432/zerqon?sslmode=disable' \
//	go test -tags postgres ./internal/storage -run TestChatPostgresRoundTrip

import (
	"context"
	"os"
	"testing"
)

func TestChatPostgresRoundTrip(t *testing.T) {
	dsn := os.Getenv("ZERQON_TEST_PG_DSN")
	if dsn == "" {
		t.Skip("ZERQON_TEST_PG_DSN not set")
	}
	ctx := context.Background()
	stt, err := OpenPostgres(ctx, dsn)
	if err != nil {
		t.Fatal(err)
	}
	defer stt.Close()
	st := NewChatPostgresStore(stt.SQL())

	sess := &ChatSession{Title: "pg round trip"}
	if err := st.CreateSession(ctx, sess); err != nil {
		t.Fatal(err)
	}
	if sess.ID == "" {
		t.Fatal("session id not filled")
	}

	for _, m := range []*ChatMessage{
		{SessionID: sess.ID, Role: ChatRoleUser, Body: "what did you find?"},
		{SessionID: sess.ID, Role: ChatRoleTool, Body: "http: exit=0\nTOOL{200 OK}"},
		{SessionID: sess.ID, Role: ChatRoleAssistant, Body: "Two medium findings on the login page."},
	} {
		if err := st.AppendMessage(ctx, m); err != nil {
			t.Fatal(err)
		}
	}
	// invalid roles fail closed
	if err := st.AppendMessage(ctx, &ChatMessage{SessionID: sess.ID, Role: "wizard", Body: "x"}); err == nil {
		t.Fatal("invalid role accepted")
	}

	got, err := st.ListMessages(ctx, sess.ID, 2)
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 2 || got[0].Role != ChatRoleTool || got[1].Role != ChatRoleAssistant {
		t.Fatalf("tail window: %+v", got)
	}

	if err := st.ArchiveSession(ctx, sess.ID, true); err != nil {
		t.Fatal(err)
	}
	live, err := st.ListSessions(ctx, false)
	if err != nil {
		t.Fatal(err)
	}
	for _, s := range live {
		if s.ID == sess.ID {
			t.Fatal("archived session still in the live list")
		}
	}
	if err := st.DeleteSession(ctx, sess.ID); err != nil {
		t.Fatal(err)
	}
	// cascade: messages die with the session
	msgs, err := st.ListMessages(ctx, sess.ID, 0)
	if err != nil {
		t.Fatal(err)
	}
	if len(msgs) != 0 {
		t.Fatalf("messages survived the session delete: %+v", msgs)
	}
}

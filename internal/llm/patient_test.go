package llm

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/url"
	"testing"
	"time"
)

// failing answers ChatJSON and Chat with errs in order, then succeeds.
type failing struct {
	ChatClient
	errs  []error
	calls int
}

func (f *failing) next() error {
	f.calls++
	if f.calls <= len(f.errs) {
		return f.errs[f.calls-1]
	}
	return nil
}
func (f *failing) ChatJSON(context.Context, string, string, any) (Usage, error) {
	return Usage{PromptTokens: 7}, f.next()
}
func (f *failing) Chat(context.Context, *ChatRequest) (*ChatReply, Usage, error) {
	return &ChatReply{Content: "ok"}, Usage{}, f.next()
}

var busy = &APIError{Status: 429}

func repeat(err error, n int) []error {
	out := make([]error, n)
	for i := range out {
		out[i] = err
	}
	return out
}

func TestIsTransient(t *testing.T) {
	for _, tc := range []struct {
		err  error
		want bool
	}{
		{nil, false},
		{busy, true},
		{&APIError{Status: 503}, true},
		{&APIError{Status: 401}, false},
		{&APIError{Status: 404}, false},
		{fmt.Errorf("call: %w", context.DeadlineExceeded), true},
		{&url.Error{Op: "Post", URL: "http://x", Err: io.EOF}, true},
		{&url.Error{Op: "Post", URL: "http://x", Err: context.Canceled}, false},
		{fmt.Errorf("read: %w", io.ErrUnexpectedEOF), true},
		{&BadJSONError{Err: errors.New("x")}, false},
		{errors.New("something else"), false},
		{&OutageError{Err: busy}, false},
	} {
		if got := IsTransient(tc.err); got != tc.want {
			t.Errorf("IsTransient(%v) = %v, want %v", tc.err, got, tc.want)
		}
	}
}

func TestPatientWaitsOutAnOutage(t *testing.T) {
	m := &failing{errs: repeat(busy, 6)}
	told := 0
	p := &Patient{ChatClient: m, Outage: Outage{Base: time.Millisecond, Max: 2 * time.Millisecond},
		OnOutage: func(error, time.Duration) { told++ }}
	if u, err := p.ChatJSON(context.Background(), "", "", nil); err != nil || u.PromptTokens != 7 || m.calls != 7 || told != 1 {
		t.Fatalf("err=%v usage=%+v calls=%d told=%d", err, u, m.calls, told)
	}
	m.calls = 0
	if r, _, err := p.Chat(context.Background(), &ChatRequest{}); err != nil || r.Content != "ok" || m.calls != 7 {
		t.Fatalf("chat err=%v reply=%+v calls=%d", err, r, m.calls)
	}
}

func TestPatientGivesUp(t *testing.T) {
	quick := Outage{Base: time.Millisecond, Limit: time.Nanosecond}
	for name, tc := range map[string]struct {
		err   error
		ctx   context.Context
		calls int
	}{
		"limit, after the minimum tries": {busy, context.Background(), outageMinTries},
		"waiting cannot fix it":          {&APIError{Status: 401}, context.Background(), 1},
		"caller does not wait":           {busy, WithoutWait(context.Background()), 1},
	} {
		m := &failing{errs: repeat(tc.err, 50)}
		_, err := (&Patient{ChatClient: m, Outage: quick}).ChatJSON(tc.ctx, "", "", nil)
		if !errors.Is(err, tc.err) || m.calls != tc.calls {
			t.Errorf("%s: err=%v calls=%d, want %d", name, err, m.calls, tc.calls)
		}
		var outage *OutageError
		if errors.As(err, &outage) != (tc.calls > 1) {
			t.Errorf("%s: outage error = %v", name, err)
		}
	}
}

func TestPatientStopsWithTheCampaign(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	m := &failing{errs: repeat(busy, 50)}
	p := &Patient{ChatClient: m, Outage: Outage{Base: time.Hour, Max: time.Hour},
		OnOutage: func(error, time.Duration) { time.AfterFunc(10*time.Millisecond, cancel) }}
	if _, err := p.ChatJSON(ctx, "", "", nil); !errors.Is(err, context.Canceled) || m.calls != 1 {
		t.Fatalf("err=%v calls=%d", err, m.calls)
	}
}

func TestOutageWaitGrowsToItsCap(t *testing.T) {
	o := Outage{}.withDefaults()
	for n, want := range map[int]time.Duration{1: 5 * time.Second, 2: 10 * time.Second, 5: time.Minute, 500: time.Minute} {
		if got := o.wait(n); got < want || got > want+want/5 {
			t.Errorf("wait(%d) = %s, want %s plus at most 20%%", n, got, want)
		}
	}
}

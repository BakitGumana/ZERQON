package llm

// A provider outage usually ends by itself: a rate limit resets, a gateway
// restarts, the network comes back. Patient waits those out, so a long run
// does not end because the provider was busy for a minute. Failures that
// waiting cannot fix (a bad key, an unknown model, a malformed reply) return
// at once.

import (
	"context"
	"errors"
	"fmt"
	"io"
	"math/rand/v2"
	"net"
	"net/http"
	"time"
)

// Outage is the retry policy for temporary model failures. Zero fields take
// the defaults.
type Outage struct {
	Base  time.Duration // first wait, doubled on every further failure (5s)
	Max   time.Duration // longest single wait (1m)
	Limit time.Duration // give up once the outage has lasted this long (10m)
}

// outageMinTries is how many calls fail before Limit applies: with slow
// timeouts a single failed call can outlast it.
const outageMinTries = 3

func (o Outage) withDefaults() Outage {
	if o.Base <= 0 {
		o.Base = 5 * time.Second
	}
	if o.Max <= 0 {
		o.Max = time.Minute
	}
	if o.Limit <= 0 {
		o.Limit = 10 * time.Minute
	}
	return o
}

// wait is the pause after the nth failure (1-based), with up to 20% added so
// parallel callers do not all return to a busy provider at the same moment.
func (o Outage) wait(n int) time.Duration {
	d := o.Base
	for i := 1; i < n && d < o.Max; i++ {
		d *= 2
	}
	d = min(d, o.Max)
	return d + rand.N(d/5+1)
}

// OutageError is the error of an outage that outlasted the policy. It is not
// transient: the waiting has already been done.
type OutageError struct {
	Tries int
	For   time.Duration
	Err   error
}

func (e *OutageError) Error() string {
	return fmt.Sprintf("model unavailable after %d tries over %s: %v", e.Tries, e.For.Round(time.Second), e.Err)
}
func (e *OutageError) Unwrap() error   { return e.Err }
func (e *OutageError) Transient() bool { return false }

// TransientStatus reports HTTP statuses that a later call may not see again.
func TransientStatus(status int) bool {
	return status == http.StatusTooManyRequests || status == http.StatusRequestTimeout || status >= 500
}

// IsTransient reports whether a failed model call is worth repeating later.
// An error that knows better says so with a Transient() bool method.
func IsTransient(err error) bool {
	if err == nil || errors.Is(err, context.Canceled) {
		return false
	}
	var t interface{ Transient() bool }
	if errors.As(err, &t) {
		return t.Transient()
	}
	var api *APIError
	if errors.As(err, &api) {
		return TransientStatus(api.Status)
	}
	var ne net.Error // includes *url.Error and context.DeadlineExceeded
	return errors.As(err, &ne) || errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF)
}

type noWaitKey struct{}

// WithoutWait makes a Patient client fail at once under ctx: for optional
// calls that are not worth holding the caller up.
func WithoutWait(ctx context.Context) context.Context {
	return context.WithValue(ctx, noWaitKey{}, true)
}

// Patient wraps a client so its completions wait out temporary outages.
type Patient struct {
	ChatClient
	Outage Outage
	// OnOutage runs once per call that starts waiting. Optional.
	OnOutage func(err error, limit time.Duration)
	// OnUsage runs after every call that reported usage, failed ones
	// included, with the caller's context. Optional.
	OnUsage func(ctx context.Context, u Usage)
}

func (p *Patient) report(ctx context.Context, u Usage) {
	if p.OnUsage != nil && u.Total() > 0 {
		p.OnUsage(ctx, u)
	}
}

// ChatJSON implements Client.
func (p *Patient) ChatJSON(ctx context.Context, system, user string, out any) (usage Usage, err error) {
	err = p.hold(ctx, func() (cerr error) {
		usage, cerr = p.ChatClient.ChatJSON(ctx, system, user, out)
		p.report(ctx, usage)
		return cerr
	})
	return usage, err
}

// Chat implements ChatClient.
func (p *Patient) Chat(ctx context.Context, req *ChatRequest) (reply *ChatReply, usage Usage, err error) {
	err = p.hold(ctx, func() (cerr error) {
		reply, usage, cerr = p.ChatClient.Chat(ctx, req)
		p.report(ctx, usage)
		return cerr
	})
	return reply, usage, err
}

// Rotate and LastServed pass through to clients that offer them, such as a
// profile chain.
func (p *Patient) Rotate() {
	if r, ok := p.ChatClient.(interface{ Rotate() }); ok {
		r.Rotate()
	}
}

func (p *Patient) LastServed() string {
	if s, ok := p.ChatClient.(interface{ LastServed() string }); ok {
		return s.LastServed()
	}
	return p.Model()
}

func (p *Patient) hold(ctx context.Context, call func() error) error {
	policy := p.Outage.withDefaults()
	var since time.Time
	for n := 1; ; n++ {
		err := call()
		if err == nil || ctx.Err() != nil || !IsTransient(err) || ctx.Value(noWaitKey{}) != nil {
			return err
		}
		if n == 1 {
			since = time.Now()
			if p.OnOutage != nil {
				p.OnOutage(err, policy.Limit)
			}
		}
		if lasted := time.Since(since); n >= outageMinTries && lasted >= policy.Limit {
			return &OutageError{Tries: n, For: lasted, Err: err}
		}
		timer := time.NewTimer(policy.wait(n))
		select {
		case <-ctx.Done():
			timer.Stop()
			return ctx.Err()
		case <-timer.C:
		}
	}
}

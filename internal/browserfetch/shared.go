package browserfetch

// The shared browser (governance C): ONE persistent browser that both the
// agent and the operator drive, with a lease arbitrating who is in control.
//
// The agent renders through it for evidence and JS-heavy checks; when a
// human verification appears (captcha, email code, 2FA), the operator takes
// over - the agent's browser actions are REFUSED while the lease is held,
// the operator solves the challenge in the same tab (live view + input
// relay), and on hand-back the agent continues exactly where the operator
// left off. An idle lease expires automatically so an operator walking away
// never wedges a task.

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"sync"
	"time"
)

// Holder names who controls the shared browser.
type Holder string

const (
	HolderAgent    Holder = "agent"
	HolderOperator Holder = "operator"
)

// ErrOperatorHold is returned to agent actions while the operator's lease
// is active. The tool surfaces it as a refusal, not an error: the agent
// should wait or move on, and ask_operator for the hand-back.
var ErrOperatorHold = errors.New("browserfetch: operator holds the shared browser (take-over active)")

// ErrNoLease is returned when an operator action arrives with no active
// operator lease.
var ErrNoLease = errors.New("browserfetch: no active operator lease")

// maxLeaseActions bounds the recorded operator action log.
const maxLeaseActions = 50

// LeaseState is the arbitration state, rendered verbatim in the console.
type LeaseState struct {
	Holder     Holder    `json:"holder"`
	HolderName string    `json:"holder_name,omitempty"`
	Reason     string    `json:"reason,omitempty"`
	Since      time.Time `json:"since,omitempty"`
	Expires    time.Time `json:"expires,omitempty"`
	URL        string    `json:"url,omitempty"`
	Actions    []string  `json:"actions,omitempty"`
}

// expired reports whether an operator lease has lapsed (auto-release).
func (l LeaseState) expired(now time.Time) bool {
	return l.Holder == HolderOperator && !l.Expires.IsZero() && now.After(l.Expires)
}

// SharedBrowser is one browser shared between agent and operator.
// The lease methods are pure state and safe without a booted browser;
// the action methods boot lazily like Session.
type SharedBrowser struct {
	mu       sync.Mutex
	execPath string
	profile  string
	headless bool
	timeout  time.Duration
	lockTO   time.Duration

	session *Session // the rendering engine (booted lazily)
	bootErr error

	lease LeaseState
}

// SharedOption configures a SharedBrowser.
type SharedOption func(*SharedBrowser)

// WithSharedProfile persists browser state (cookies, logins) under dir.
func WithSharedProfile(dir string) SharedOption {
	return func(s *SharedBrowser) { s.profile = dir }
}

// WithLockTimeout sets the operator lease duration (default 15m).
func WithLockTimeout(d time.Duration) SharedOption {
	return func(s *SharedBrowser) { s.lockTO = d }
}

// NewShared prepares the shared browser; the browser boots lazily.
func NewShared(opts ...SharedOption) (*SharedBrowser, error) {
	s := &SharedBrowser{
		execPath: "", // the session owns discovery
		headless: true,
		timeout:  45 * time.Second,
		lockTO:   15 * time.Minute,
		lease:    LeaseState{Holder: HolderAgent},
	}
	// Options first: the profile (if any) must reach NewSession, which hands
	// it to the browser at boot.
	for _, o := range opts {
		o(s)
	}
	sess, err := NewSession(s.profile)
	if err != nil {
		return nil, err
	}
	s.session = sess
	return s, nil
}

// State returns the effective lease (an expired operator hold reads as
// released - auto-release on read).
func (s *SharedBrowser) State() LeaseState {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.effective()
}

// effective requires s.mu held.
func (s *SharedBrowser) effective() LeaseState {
	if s.lease.expired(time.Now()) || s.lease.Holder == "" {
		s.lease = LeaseState{Holder: HolderAgent, URL: s.lease.URL}
	}
	return s.lease
}

// AgentGuard refuses agent actions while the operator holds the lease.
func (s *SharedBrowser) AgentGuard() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.effective().Holder == HolderOperator {
		return ErrOperatorHold
	}
	return nil
}

// TakeOver claims the operator lease (force-claim: a stale or abandoned
// hold is replaced; the previous lease is visible in State history only
// through the console's event log). reason documents why (captcha, 2FA…).
func (s *SharedBrowser) TakeOver(by, reason string) LeaseState {
	if strings.TrimSpace(by) == "" {
		by = "operator"
	}
	now := time.Now()
	s.mu.Lock()
	defer s.mu.Unlock()
	s.lease = LeaseState{
		Holder:     HolderOperator,
		HolderName: by,
		Reason:     strings.TrimSpace(reason),
		Since:      now,
		Expires:    now.Add(s.lockTO),
		URL:        s.lease.URL,
	}
	return s.lease
}

// HandBack releases the operator lease. The agent continues in the SAME
// tab - the URL rides the returned state. Releasing an idle lease is a
// no-op that returns the current state.
func (s *SharedBrowser) HandBack(by string) LeaseState {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.effective().Holder != HolderOperator {
		return s.lease
	}
	s.lease = LeaseState{Holder: HolderAgent, URL: s.lease.URL}
	return s.lease
}

// Extend pushes the operator lease's expiry out (the console's live view
// heartbeats this so an active operator is not expired mid-solve).
func (s *SharedBrowser) Extend() (LeaseState, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.effective().Holder != HolderOperator {
		return s.lease, ErrNoLease
	}
	s.lease.Expires = time.Now().Add(s.lockTO)
	return s.lease, nil
}

// WithTab runs fn on the shared tab, serialized with every other renderer
// operation and refused while the operator holds the lease. Direct CDP
// actions (the browser tool's eval/click/fill) must go through this rather
// than a raw tab context: concurrent chromedp.Run calls on one context panic
// inside chromedp ("close of closed channel") and kill the console.
func (s *SharedBrowser) WithTab(ctx context.Context, fn func(context.Context) error) error {
	if err := s.AgentGuard(); err != nil {
		return err
	}
	sess, err := s.boot()
	if err != nil {
		return err
	}
	return sess.WithTab(ctx, fn)
}

// boot lazily starts the underlying session. s.mu must NOT be held (the
// session serializes its own renders).
func (s *SharedBrowser) boot() (*Session, error) {
	s.mu.Lock()
	err := s.bootErr
	s.mu.Unlock()
	if err != nil {
		return nil, err
	}
	if err := s.session.Ensure(); err != nil {
		return nil, err
	}
	return s.session, nil
}

// RenderPage is the AGENT render path: refused while the operator holds.
func (s *SharedBrowser) RenderPage(ctx context.Context, rawURL string) (int, string, []byte, error) {
	if err := s.AgentGuard(); err != nil {
		return 0, "", nil, err
	}
	sess, err := s.boot()
	if err != nil {
		return 0, "", nil, err
	}
	status, ct, body, err := sess.RenderPage(ctx, rawURL)
	s.record(fmt.Sprintf("agent render %s → %d", trimURL(rawURL), status))
	return status, ct, body, err
}

// Screenshot returns the current viewport as PNG. Either side may take one;
// it is the console's live view.
func (s *SharedBrowser) Screenshot(ctx context.Context) ([]byte, string, error) {
	sess, err := s.boot()
	if err != nil {
		return nil, "", err
	}
	shot, loc, serr := sess.CaptureScreenshot()
	if serr != nil {
		return nil, "", serr
	}
	s.mu.Lock()
	s.lease.URL = loc
	s.mu.Unlock()
	return shot, loc, nil
}

// SetViewport resizes the shared page to the console's live view.
func (s *SharedBrowser) SetViewport(w, h int64) error { return s.session.SetViewport(w, h) }

// ---- operator input relay (each requires the active lease) -------------

// OperatorNavigate drives the tab to url during a take-over.
func (s *SharedBrowser) OperatorNavigate(ctx context.Context, rawURL string) error {
	sess, err := s.leased()
	if err != nil {
		return err
	}
	if _, _, _, nerr := sess.RenderPage(ctx, rawURL); nerr != nil {
		return nerr
	}
	s.record("operator navigate " + trimURL(rawURL))
	return nil
}

// OperatorClick clicks at viewport coordinates (the operator's pointer):
// a pressed+released left mouse event pair at the position.
func (s *SharedBrowser) OperatorClick(ctx context.Context, x, y float64) error {
	sess, err := s.leased()
	if err != nil {
		return err
	}
	if cerr := sess.Click(x, y); cerr != nil {
		return cerr
	}
	s.record(fmt.Sprintf("operator click %.0f,%.0f", x, y))
	return nil
}

// OperatorMouse relays a raw mouse action ("down", "move" or "up") so the
// operator can click AND drag inside the live view. Moves are not recorded -
// a drag fires dozens and would flood the action log.
func (s *SharedBrowser) OperatorMouse(ctx context.Context, action string, x, y float64) error {
	sess, err := s.leased()
	if err != nil {
		return err
	}
	switch action {
	case "down":
		err = sess.MouseDown(x, y)
	case "move":
		err = sess.MouseMove(x, y)
	case "up":
		err = sess.MouseUp(x, y)
	default:
		return fmt.Errorf("browserfetch: unknown mouse action %q", action)
	}
	if err != nil {
		return err
	}
	if action == "down" || action == "up" {
		s.record(fmt.Sprintf("operator mouse %s %.0f,%.0f", action, x, y))
	}
	return nil
}

// OperatorScroll dispatches a wheel event (CSS pixels) so the operator can
// scroll the page inside the live view.
func (s *SharedBrowser) OperatorScroll(ctx context.Context, dx, dy float64) error {
	sess, err := s.leased()
	if err != nil {
		return err
	}
	if serr := sess.Scroll(dx, dy); serr != nil {
		return serr
	}
	s.record(fmt.Sprintf("operator scroll %.0f,%.0f", dx, dy))
	return nil
}

// OperatorType inserts literal text into the focused element.
func (s *SharedBrowser) OperatorType(ctx context.Context, text string) error {
	sess, err := s.leased()
	if err != nil {
		return err
	}
	if terr := sess.InsertText(text); terr != nil {
		return terr
	}
	s.record(fmt.Sprintf("operator type %d chars", len(text)))
	return nil
}

// OperatorKey sends a special key (Enter, Tab, Escape…).
func (s *SharedBrowser) OperatorKey(ctx context.Context, key string) error {
	sess, err := s.leased()
	if err != nil {
		return err
	}
	if kerr := sess.PressKey(key); kerr != nil {
		return kerr
	}
	s.record("operator key " + key)
	return nil
}

// leased verifies the operator lease then returns the booted session.
func (s *SharedBrowser) leased() (*Session, error) {
	s.mu.Lock()
	st := s.effective()
	s.mu.Unlock()
	if st.Holder != HolderOperator {
		return nil, ErrNoLease
	}
	return s.boot()
}

// record appends to the lease's action log (bounded), whatever the holder.
func (s *SharedBrowser) record(action string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.lease.Actions = append(s.lease.Actions, time.Now().UTC().Format("15:04:05")+" "+action)
	if len(s.lease.Actions) > maxLeaseActions {
		s.lease.Actions = s.lease.Actions[len(s.lease.Actions)-maxLeaseActions:]
	}
}

// Close tears the browser down.
func (s *SharedBrowser) Close() {
	s.mu.Lock()
	sess := s.session
	s.mu.Unlock()
	if sess != nil {
		sess.Close()
	}
}

func trimURL(u string) string {
	if len(u) > 80 {
		return u[:80] + "…"
	}
	return u
}

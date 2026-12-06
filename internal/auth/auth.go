// Package auth is the v2 platform's identity layer (plan section 8,
// recommended shape): one admin created through a one-time /setup token,
// bcrypt passwords, HS256 JWT session cookies, per-IP login rate limiting,
// and AES-256-GCM secrets at rest in the engine schema.
package auth

import (
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"sync"
	"time"

	"golang.org/x/crypto/bcrypt"

	"github.com/IloveSinigang666/zerqon/internal/graph"
)

// ErrUnauthorized covers every identity failure with one shape (no user
// enumeration: login failures do not reveal whether the account exists).
var ErrUnauthorized = errors.New("auth: unauthorized")

// ErrSetupDone is returned when the admin already exists.
var ErrSetupDone = errors.New("auth: setup already completed")

// User is one account row.
type User struct {
	ID    string
	Email string
	Role  string // admin (roles deferred per plan)
}

// Store persists users.
type Store interface {
	CreateUser(ctx context.Context, email, pwHash, role string) (string, error)
	UserByEmail(ctx context.Context, email string) (*User, string, error) // user + pw hash
	CountUsers(ctx context.Context) (int, error)
}

// Service is the auth facade.
type Service struct {
	store        Store
	secret       []byte // JWT signing key
	limiter      *rateLimiter
	pendingSetup string // one-time /setup token, armed at startup
}

// New builds the service.
func New(store Store, jwtSecret []byte) *Service {
	return &Service{store: store, secret: jwtSecret, limiter: newRateLimiter()}
}

// SetupToken generates the one-time setup token printed at first start.
func SetupToken() (string, error) {
	var raw [32]byte
	if _, err := rand.Read(raw[:]); err != nil {
		return "", err
	}
	return base64.RawURLEncoding.EncodeToString(raw[:]), nil
}

// Setup creates the first admin when the one-time token matches. Completion
// is checked first: once an admin exists, no token can create another user.
func (s *Service) Setup(ctx context.Context, setupToken, email, password string) (*User, error) {
	count, err := s.store.CountUsers(ctx)
	if err != nil {
		return nil, err
	}
	if count > 0 {
		return nil, ErrSetupDone
	}
	if s.pendingSetup == "" || subtle.ConstantTimeCompare([]byte(setupToken), []byte(s.pendingSetup)) != 1 {
		return nil, ErrUnauthorized
	}
	u, err := s.CreateUser(ctx, email, password, "admin")
	if err != nil {
		return nil, err
	}
	s.pendingSetup = "" // one-time
	return u, nil
}

// BeginSetup arms the one-time token for this process.
func (s *Service) BeginSetup(token string) { s.pendingSetup = token }

// CreateUser registers a user with a bcrypt hash.
func (s *Service) CreateUser(ctx context.Context, email, password, role string) (*User, error) {
	email = strings.ToLower(strings.TrimSpace(email))
	if !strings.Contains(email, "@") {
		return nil, fmt.Errorf("auth: invalid email %q", email)
	}
	if len(password) < 10 {
		return nil, fmt.Errorf("auth: password must be at least 10 characters")
	}
	hash, err := bcrypt.GenerateFromPassword([]byte(password), bcrypt.DefaultCost)
	if err != nil {
		return nil, err
	}
	id, err := s.store.CreateUser(ctx, email, string(hash), role)
	if err != nil {
		return nil, err
	}
	return &User{ID: id, Email: email, Role: role}, nil
}

// Login verifies credentials (rate limited per IP) and issues a session JWT.
func (s *Service) Login(ctx context.Context, ip, email, password string) (string, *User, error) {
	if !s.limiter.allow(ip) {
		return "", nil, fmt.Errorf("auth: too many login attempts; slow down")
	}
	u, hash, err := s.store.UserByEmail(ctx, strings.ToLower(strings.TrimSpace(email)))
	if err != nil {
		return "", nil, ErrUnauthorized
	}
	if bcrypt.CompareHashAndPassword([]byte(hash), []byte(password)) != nil {
		return "", nil, ErrUnauthorized
	}
	tok, err := s.sessionToken(u, 24*time.Hour)
	if err != nil {
		return "", nil, err
	}
	return tok, u, nil
}

// Verify validates a session JWT and returns its claims.
func (s *Service) Verify(token string) (*Claims, error) {
	return verifyJWT(token, s.secret)
}

// Claims are the session claims.
type Claims struct {
	UserID string `json:"uid"`
	Email  string `json:"email"`
	Role   string `json:"role"`
	Expiry int64  `json:"exp"`
}

func (s *Service) sessionToken(u *User, ttl time.Duration) (string, error) {
	claims := Claims{UserID: u.ID, Email: u.Email, Role: u.Role, Expiry: time.Now().Add(ttl).Unix()}
	header := base64.RawURLEncoding.EncodeToString([]byte(`{"alg":"HS256","typ":"JWT"}`))
	payload, err := json.Marshal(claims)
	if err != nil {
		return "", err
	}
	body := base64.RawURLEncoding.EncodeToString(payload)
	mac := hmac.New(sha256.New, s.secret)
	mac.Write([]byte(header + "." + body))
	return header + "." + body + "." + base64.RawURLEncoding.EncodeToString(mac.Sum(nil)), nil
}

func verifyJWT(token string, secret []byte) (*Claims, error) {
	parts := strings.Split(token, ".")
	if len(parts) != 3 {
		return nil, ErrUnauthorized
	}
	mac := hmac.New(sha256.New, secret)
	mac.Write([]byte(parts[0] + "." + parts[1]))
	want := base64.RawURLEncoding.EncodeToString(mac.Sum(nil))
	if subtle.ConstantTimeCompare([]byte(want), []byte(parts[2])) != 1 {
		return nil, ErrUnauthorized
	}
	payload, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		return nil, ErrUnauthorized
	}
	var claims Claims
	if err := json.Unmarshal(payload, &claims); err != nil {
		return nil, ErrUnauthorized
	}
	if time.Now().Unix() >= claims.Expiry {
		return nil, ErrUnauthorized
	}
	return &claims, nil
}

// ---- login rate limiting (10/min/IP, plan) --------------------------------

type rateLimiter struct {
	mu      sync.Mutex
	buckets map[string][]time.Time
}

func newRateLimiter() *rateLimiter { return &rateLimiter{buckets: map[string][]time.Time{}} }

func (r *rateLimiter) allow(ip string) bool {
	const window = time.Minute
	const max = 10
	r.mu.Lock()
	defer r.mu.Unlock()
	now := time.Now()
	keep := r.buckets[ip][:0]
	for _, t := range r.buckets[ip] {
		if now.Sub(t) < window {
			keep = append(keep, t)
		}
	}
	if len(keep) >= max {
		r.buckets[ip] = keep
		return false
	}
	r.buckets[ip] = append(keep, now)
	return true
}

// newID reuses the graph's generator so auth needs no extra dependency.
var newID = graph.NewID

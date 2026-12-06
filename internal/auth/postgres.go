package auth

// PostgreSQL user store over engine.users.

import (
	"context"
	"database/sql"
	"errors"
	"strings"
)

// PostgresStore persists users in the engine schema.
type PostgresStore struct {
	db *sql.DB
}

// NewPostgresStore wires the user store (engine schema applied).
func NewPostgresStore(db *sql.DB) *PostgresStore { return &PostgresStore{db: db} }

func (p *PostgresStore) CreateUser(ctx context.Context, email, pwHash, role string) (string, error) {
	qry := `INSERT INTO engine.users (email, pw_hash, role) VALUES ($1,$2,$3) RETURNING id`
	var id string
	if err := p.db.QueryRowContext(ctx, qry, email, pwHash, role).Scan(&id); err != nil {
		if strings.Contains(err.Error(), "duplicate key") {
			return "", errors.New("auth: email already registered")
		}
		return "", err
	}
	return id, nil
}

func (p *PostgresStore) UserByEmail(ctx context.Context, email string) (*User, string, error) {
	qry := `SELECT id, email, role, pw_hash FROM engine.users WHERE email = $1`
	u := &User{}
	var hash string
	if err := p.db.QueryRowContext(ctx, qry, email).Scan(&u.ID, &u.Email, &u.Role, &hash); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return nil, "", ErrUnauthorized
		}
		return nil, "", err
	}
	return u, hash, nil
}

func (p *PostgresStore) CountUsers(ctx context.Context) (int, error) {
	var n int
	err := p.db.QueryRowContext(ctx, `SELECT count(*) FROM engine.users`).Scan(&n)
	return n, err
}

package auth

// Secrets at rest (plan: AES-256-GCM in keys/secret.key, refuse to start
// when sealed data exists without the key). Values are sealed with a fresh
// nonce per write and authenticated — tampering fails to open.

import (
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"crypto/sha256"
	"database/sql"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"

	"github.com/IloveSinigang666/zerqon/internal/graph"
)

// ErrSealedWithoutKey is the startup-fatal condition.
var ErrSealedWithoutKey = errors.New("auth: sealed secrets exist but the key file is missing")

// SecretsStore seals values with AES-256-GCM under the master key and
// persists them in engine.secrets.
type SecretsStore struct {
	key []byte
	db  *sql.DB
	gcm cipher.AEAD
}

// LoadOrCreateKey loads keys/secret.key (0600) or creates it. The key is
// derived to 32 bytes for AES-256.
// DefaultKeysDir is the machine-local home for secret.key. Anchored to the
// user config dir (not the process working directory): a launcher that
// starts the console from a different folder must never derive a different
// sealing key from the same database.
func DefaultKeysDir() string {
	dir, err := os.UserConfigDir()
	if err != nil {
		dir = "."
	}
	return filepath.Join(dir, "zerqon", "keys")
}

func LoadOrCreateKey(dir string) ([]byte, error) {
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, fmt.Errorf("auth: keys dir: %w", err)
	}
	path := filepath.Join(dir, "secret.key")
	if data, err := os.ReadFile(path); err == nil {
		key := strings.TrimSpace(string(data))
		if len(key) < 32 {
			return nil, fmt.Errorf("auth: %s is too short to derive a key", path)
		}
		return deriveKey(key), nil
	}
	var raw [32]byte
	if _, err := rand.Read(raw[:]); err != nil {
		return nil, err
	}
	if err := os.WriteFile(path, []byte(fmt.Sprintf("%x\n", raw)), 0o600); err != nil {
		return nil, fmt.Errorf("auth: write key (0600): %w", err)
	}
	return deriveKey(fmt.Sprintf("%x", raw)), nil
}

func deriveKey(secret string) []byte {
	out := sha256.Sum256([]byte("zerqon-secrets-v1:" + secret))
	return out[:]
}

// NewSecretsStore opens the store and verifies the key against any existing
// sealed data.
func NewSecretsStore(db *sql.DB, key []byte) (*SecretsStore, error) {
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}
	s := &SecretsStore{key: key, db: db, gcm: gcm}
	// Refuse to start when sealed data exists that this key cannot open.
	rows, err := db.QueryContext(context.Background(), `SELECT v_sealed FROM engine.secrets LIMIT 5`)
	if err == nil {
		defer rows.Close()
		for rows.Next() {
			var sealed []byte
			if err := rows.Scan(&sealed); err != nil {
				return nil, err
			}
			if _, err := s.open(sealed); err != nil {
				return nil, ErrSealedWithoutKey
			}
		}
	}
	return s, nil
}

func (s *SecretsStore) seal(plain []byte) ([]byte, error) {
	return SealWithKey(s.key, plain)
}

func (s *SecretsStore) open(sealed []byte) ([]byte, error) {
	return OpenWithKey(s.key, sealed)
}

// SealWithKey seals one value under a derived AES-256-GCM key (fresh nonce
// per call). Shared with the file-backed session store so every secret at
// rest uses the same envelope.
func SealWithKey(key, plain []byte) ([]byte, error) {
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}
	nonce := make([]byte, gcm.NonceSize())
	if _, err := io.ReadFull(rand.Reader, nonce); err != nil {
		return nil, err
	}
	return gcm.Seal(nonce, nonce, plain, nil), nil
}

// OpenWithKey opens a value sealed by SealWithKey.
func OpenWithKey(key, sealed []byte) ([]byte, error) {
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}
	if len(sealed) < gcm.NonceSize() {
		return nil, errors.New("auth: sealed blob too short")
	}
	return gcm.Open(nil, sealed[:gcm.NonceSize()], sealed[gcm.NonceSize():], nil)
}

// Set seals and stores one secret.
func (s *SecretsStore) Set(ctx context.Context, name string, value []byte) error {
	sealed, err := s.seal(value)
	if err != nil {
		return err
	}
	qry := `
INSERT INTO engine.secrets (k, v_sealed) VALUES ($1,$2)
ON CONFLICT (k) DO UPDATE SET v_sealed = EXCLUDED.v_sealed, updated_at = now()`
	_, err = s.db.ExecContext(ctx, qry, name, sealed)
	return err
}

// Get opens one secret.
func (s *SecretsStore) Get(ctx context.Context, name string) ([]byte, error) {
	var sealed []byte
	err := s.db.QueryRowContext(ctx, `SELECT v_sealed FROM engine.secrets WHERE k = $1`, name).Scan(&sealed)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, graph.ErrNotFound
	}
	if err != nil {
		return nil, err
	}
	return s.open(sealed)
}

// Delete removes one secret.
func (s *SecretsStore) Delete(ctx context.Context, name string) error {
	_, err := s.db.ExecContext(ctx, `DELETE FROM engine.secrets WHERE k = $1`, name)
	return err
}

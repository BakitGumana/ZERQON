package auth

// Secrets at rest (plan: AES-256-GCM in keys/secret.key, refuse to start
// when sealed data exists without the key). Values are sealed with a fresh
// nonce per write and authenticated - tampering fails to open.

import (
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"crypto/sha256"
	"database/sql"
	"encoding/base64"
	"encoding/hex"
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

// LoadOrCreateKey resolves the sealing key in this order:
//  1. ZERQON_SECRET_KEY (hex or base64, 32 bytes decoded) - for headless
//     deployments with no persistent disk, where a generated key file
//     would not survive a restart and sealed data would be unrecoverable;
//  2. keys/secret.key (created 0600 on first use).
//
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
	if env := strings.TrimSpace(os.Getenv("ZERQON_SECRET_KEY")); env != "" {
		key, err := parseExternalKey(env)
		if err != nil {
			return nil, err
		}
		return key, nil
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, fmt.Errorf("auth: keys dir: %w", err)
	}
	path := filepath.Join(dir, "secret.key")
	if data, err := os.ReadFile(path); err == nil {
		key := strings.TrimSpace(string(data))
		if len(key) < 32 {
			return nil, fmt.Errorf("auth: %s is too short to derive a key", path)
		}
		return DeriveKey(key), nil
	}
	var raw [32]byte
	if _, err := rand.Read(raw[:]); err != nil {
		return nil, err
	}
	if err := os.WriteFile(path, []byte(fmt.Sprintf("%x\n", raw)), 0o600); err != nil {
		return nil, fmt.Errorf("auth: write key (0600): %w", err)
	}
	return DeriveKey(fmt.Sprintf("%x", raw)), nil
}

// parseExternalKey decodes ZERQON_SECRET_KEY: 64 hex chars or 32 bytes
// base64. A weak key is refused, not derived down to - the env var is a
// deployment choice, not an excuse for a short secret.
func parseExternalKey(env string) ([]byte, error) {
	if raw, err := hex.DecodeString(env); err == nil && len(raw) == 32 {
		return DeriveKey(env), nil
	}
	if raw, err := base64.StdEncoding.DecodeString(env); err == nil && len(raw) == 32 {
		return DeriveKey(env), nil
	}
	return nil, errors.New("auth: ZERQON_SECRET_KEY must decode to 32 bytes (64 hex chars or base64)")
}

// RotateSecrets re-seals every secret from under oldKey to newKey. It is
// the whole rotation story: the rows are rewritten in one transaction and
// the caller swaps the key file AFTER this returns successfully. A failure
// mid-way leaves the old key valid for every row (single transaction).
func RotateSecrets(ctx context.Context, db *sql.DB, oldKey, newKey []byte) (int, error) {
	if len(oldKey) != 32 || len(newKey) != 32 {
		return 0, errors.New("auth: rotation keys must be 32 bytes")
	}
	rows, err := db.QueryContext(ctx, `SELECT k, v_sealed FROM engine.secrets`)
	if err != nil {
		return 0, err
	}
	type row struct {
		k      string
		sealed []byte
	}
	var rowsData []row
	for rows.Next() {
		var r row
		if err := rows.Scan(&r.k, &r.sealed); err != nil {
			_ = rows.Close()
			return 0, err
		}
		rowsData = append(rowsData, r)
	}
	_ = rows.Close()
	if err := rows.Err(); err != nil {
		return 0, err
	}

	tx, err := db.BeginTx(ctx, nil)
	if err != nil {
		return 0, err
	}
	defer tx.Rollback() //nolint:errcheck
	for _, r := range rowsData {
		plain, err := OpenWithKey(oldKey, r.sealed)
		if err != nil {
			return 0, fmt.Errorf("auth: rotate %s: old key cannot open this row: %w", r.k, err)
		}
		sealed, err := SealWithKey(newKey, plain)
		if err != nil {
			return 0, err
		}
		if _, err := tx.ExecContext(ctx,
			`UPDATE engine.secrets SET v_sealed = $2, updated_at = now() WHERE k = $1`, r.k, sealed); err != nil {
			return 0, err
		}
	}
	if err := tx.Commit(); err != nil {
		return 0, err
	}
	return len(rowsData), nil
}

// DeriveKey stretches a secret string to the 32-byte AES key. Exported for
// the rotation command: the new key file's raw bytes must derive to exactly
// the key the rows were re-sealed under.
func DeriveKey(secret string) []byte {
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
		defer func() { _ = rows.Close() }()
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

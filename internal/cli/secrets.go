package cli

// zerqon secrets rotate: re-seal every stored secret under a fresh key and
// swap the key file. The database rewrite happens in one transaction
// (auth.RotateSecrets); the key file is replaced only after that succeeds,
// with the old key kept as secret.key.bak - a crash mid-rotation leaves the
// old key valid for every row, never a half-rotated store.

import (
	"crypto/rand"
	"fmt"
	"os"
	"path/filepath"

	"github.com/spf13/cobra"

	"github.com/IloveSinigang666/zerqon/internal/auth"
)

var secretsCmd = &cobra.Command{
	Use:   "secrets",
	Short: "Manage the sealing key and stored secrets",
}

var secretsRotateCmd = &cobra.Command{
	Use:   "rotate",
	Short: "Re-seal every stored secret under a fresh key (keys/secret.key)",
	RunE:  runSecretsRotate,
}

func init() {
	secretsCmd.AddCommand(secretsRotateCmd)
	rootCmd.AddCommand(secretsCmd)
}

func runSecretsRotate(cmd *cobra.Command, args []string) error {
	if os.Getenv("ZERQON_SECRET_KEY") != "" {
		return fmt.Errorf("ZERQON_SECRET_KEY is set: the key comes from the environment, file rotation would be a lie - rotate the deployment secret instead")
	}
	dir := auth.DefaultKeysDir()
	oldRaw, err := os.ReadFile(filepath.Join(dir, "secret.key"))
	if err != nil {
		return fmt.Errorf("read current key: %w", err)
	}
	oldKey, err := auth.LoadOrCreateKey(dir)
	if err != nil {
		return err
	}
	st, err := openStore()
	if err != nil {
		return err
	}
	defer func() { _ = st.Close() }()

	var raw [32]byte
	if _, err := rand.Read(raw[:]); err != nil {
		return err
	}
	newKey := auth.DeriveKey(fmt.Sprintf("%x", raw))

	n, err := auth.RotateSecrets(cmd.Context(), st.SQL(), oldKey, newKey)
	if err != nil {
		return fmt.Errorf("rotation aborted, the old key is still valid: %w", err)
	}

	// The rows are re-sealed: swap the key file, keep the old one.
	keyPath := filepath.Join(dir, "secret.key")
	if err := os.Rename(keyPath, keyPath+".bak"); err != nil && !os.IsNotExist(err) {
		return fmt.Errorf("backup old key: %w", err)
	}
	if err := os.WriteFile(keyPath, []byte(fmt.Sprintf("%x\n", raw)), 0o600); err != nil {
		// Restore the old key file so the store stays openable.
		_ = os.WriteFile(keyPath, oldRaw, 0o600)
		return fmt.Errorf("write new key (the database is re-sealed; restore the file from .bak): %w", err)
	}
	fmt.Printf("[ok] re-sealed %d secret(s); new key written to %s (old key kept as .bak)\n", n, keyPath)
	if n == 0 {
		fmt.Println("[note] no stored secrets existed - the key file was rotated anyway")
	}
	return nil
}

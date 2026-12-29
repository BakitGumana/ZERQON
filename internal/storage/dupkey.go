package storage

// dupkey.go: dialect-agnostic duplicate-key detection. The finding dedup
// path races when two parallel workers prove the same exposure and both
// INSERT (the dedup SELECT ran before either committed); PostgreSQL reports
// a 23505 unique violation, SQLite "UNIQUE constraint failed". Both are the
// same recoverable condition: re-run the dedup and merge.

import "strings"

func isDuplicateKeyError(err error) bool {
	if err == nil {
		return false
	}
	s := strings.ToLower(err.Error())
	return strings.Contains(s, "duplicate key value") || // postgres
		strings.Contains(s, "unique constraint") || // sqlite
		strings.Contains(s, "unique violation")
}

package knowledge

import (
	"errors"
	"reflect"
	"testing"
)

func TestResolveID(t *testing.T) {
	ids := []string{"ent_abcd2222", "ent_abcd1111", "ent_ffff0000", "ent_ffff0000aa", "ev_abcd1111"}
	for _, tc := range []struct {
		name, query, want string
	}{
		{"exact", "ent_abcd1111", "ent_abcd1111"},
		{"exact wins over longer prefix match", "ent_ffff0000", "ent_ffff0000"},
		{"single prefix", "ev_abcd1", "ev_abcd1111"},
		{"surrounding space", "  ev_abcd1 ", "ev_abcd1111"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got, err := resolveID(tc.query, ids)
			if err != nil || got != tc.want {
				t.Fatalf("resolveID(%q) = %q, %v; want %q", tc.query, got, err, tc.want)
			}
		})
	}
	for _, q := range []string{"", "  ", "ent_9999", "abcd1111"} {
		if got, err := resolveID(q, ids); !errors.Is(err, ErrIDNotFound) || got != "" {
			t.Errorf("resolveID(%q) = %q, %v; want ErrIDNotFound", q, got, err)
		}
	}
	_, err := resolveID("ent_abcd", ids)
	var amb *AmbiguousIDError
	if !errors.As(err, &amb) {
		t.Fatalf("want AmbiguousIDError, got %v", err)
	}
	if want := []string{"ent_abcd1111", "ent_abcd2222"}; !reflect.DeepEqual(amb.Matches, want) {
		t.Fatalf("candidates = %v, want %v", amb.Matches, want)
	}
}

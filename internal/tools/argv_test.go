package tools

import "testing"

func TestValidateArgv(t *testing.T) {
	for _, ok := range [][]string{
		{"id"},
		{"sh", "-c", "[ -f x ] && echo ''"},
		{"[", "-f", "x", "]"},
		{"[ -f x ] && id"},
		{"[[ -f x ]] && id"},
		{"grep", "[a-z]", "f"},
	} {
		if err := ValidateArgv(ok); err != nil {
			t.Errorf("%q rejected: %v", ok, err)
		}
	}
	for _, bad := range [][]string{
		nil,
		{},
		{""},
		{"sh", "-c", "  "},
		{`["sh","-c","id"]`},
		{`['sh', '-c', 'id']`},
		{`[sh, -c, id]`},
		{` ["sh"`, "-c", "id"},
		{`[ "sh", "-c", "id" ]`},
	} {
		if err := ValidateArgv(bad); err == nil {
			t.Errorf("%q accepted", bad)
		}
	}
}

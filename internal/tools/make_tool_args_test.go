package tools

import (
	"encoding/json"
	"os/exec"
	"strings"
	"testing"
)

// The argument loop make_tool teaches must survive hostile values literally.
func TestMakeToolArgumentLoopKeepsValuesLiteral(t *testing.T) {
	var schema struct {
		Properties map[string]struct{ Description string }
	}
	if err := json.Unmarshal((&MakeTool{}).Describe(), &schema); err != nil {
		t.Fatal(err)
	}
	loop := `for kv in "$@"; do declare "$kv"; done`
	if d := schema.Properties["script"].Description; !strings.Contains(d, loop) {
		t.Fatalf("script description lost the argument loop: %s", d)
	}
	bash, err := exec.LookPath("bash")
	if err != nil {
		t.Skip("no bash on PATH")
	}
	const url = "https://e.test/?a=1&b=$(id) `id` 'x' *"
	out, err := exec.Command(bash, "-c", loop+`; printf '%s|%s' "$url" "$n"`, "mk_x", "n=2", "url="+url).CombinedOutput()
	if err != nil || string(out) != url+"|2" {
		t.Fatalf("got %q, %v; want %q", out, err, url+"|2")
	}
}

package tools

// The shaped-tool framework: structured args map onto deterministic argv,
// raw scanner output parses into bounded JSON, and metacharacters never
// reach a tool's argv.

import (
	"encoding/json"
	"strconv"
	"strings"
	"testing"
)

func TestValidateArgRejectsMetacharacters(t *testing.T) {
	for _, bad := range []string{"a;b", "a`b", "a$b", "a&b", "a|b", "a<b", "a>b", "a\nb"} {
		if err := ValidateArg("host", bad); err == nil {
			t.Fatalf("ValidateArg accepted %q", bad)
		}
	}
	if err := ValidateArg("host", "t.example"); err != nil {
		t.Fatalf("ValidateArg rejected a plain host: %v", err)
	}
}

func TestCapJSONL(t *testing.T) {
	// JSONL stream: junk dropped, objects kept as an array.
	stream := []byte("noise line\n{\"url\":\"a\",\"status\":200}\n\n{\"url\":\"b\",\"status\":404}\n{\"truncated\":true}\n")
	got := CapJSONL(stream, 10)
	var items []any
	if err := json.Unmarshal(got, &items); err != nil {
		t.Fatalf("CapJSONL output is not JSON: %v (%s)", err, got)
	}
	if len(items) != 3 {
		t.Fatalf("CapJSONL kept %d items, want 3: %s", len(items), got)
	}
	// Cap: the omission marker rides as the last element.
	var many []byte
	for i := 0; i < 50; i++ {
		many = append(many, []byte("{\"i\":"+strings.TrimSpace(strconv.Itoa(i))+"}\n")...)
	}
	got = CapJSONL(many, 10)
	if !strings.Contains(string(got), "40 more lines omitted") {
		t.Fatalf("cap marker missing: %s", got)
	}
	// Not JSONL at all: raw passthrough.
	raw := []byte("just plain text output")
	if got := CapJSONL(raw, 10); string(got) != string(raw) {
		t.Fatalf("non-JSONL input was mangled: %s", got)
	}
}

func TestCapLines(t *testing.T) {
	stream := []byte("https://a.example\nhttps://a.example\n\nhttps://b.example\n")
	got := CapLines(stream, 10)
	var items []string
	if err := json.Unmarshal(got, &items); err != nil {
		t.Fatalf("CapLines output is not a JSON array: %v", err)
	}
	if len(items) != 2 || items[0] != "https://a.example" || items[1] != "https://b.example" {
		t.Fatalf("dedupe failed: %s", got)
	}
	// Cap marker.
	var many []byte
	for i := 0; i < 30; i++ {
		many = append(many, []byte("u"+strconv.Itoa(i)+".example\n")...)
	}
	got = CapLines(many, 10)
	if !strings.Contains(string(got), "20 more lines omitted") {
		t.Fatalf("cap marker missing: %s", got)
	}
	// Binary garbage passes through.
	blob := []byte{0x00, 0xff, 0xfe}
	if got := CapLines(blob, 10); string(got) != string(blob) {
		t.Fatalf("binary input was mangled")
	}
}

func TestClipShaped(t *testing.T) {
	out := ClipShaped([]byte(strings.Repeat("x", 40<<10)))
	if len(out) >= 40<<10 {
		t.Fatal("ClipShaped did not clip")
	}
	if !strings.Contains(string(out), "truncated at") {
		t.Fatalf("truncation marker missing")
	}
	small := []byte("tiny")
	if got := ClipShaped(small); string(got) != "tiny" {
		t.Fatalf("small output was touched: %s", got)
	}
}

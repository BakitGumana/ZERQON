package tools

// Shaped tools: command-shaped capabilities with a Go-owned contract for
// BOTH directions. The plain Passthrough hands the model raw argv and gets
// raw scanner text back; a shaped tool takes STRUCTURED args (the catalog
// schema), maps them onto a deterministic argv that always carries the
// output-format flags (-json, -oX, -jsonl), and parses the sandbox output
// into compact structured JSON before the model sees it. Scanner text is
// for humans; the model's context window is for data.
//
// Execution is unchanged: the pipeline gates the call and the sandbox runs
// the argv (invariant 8). This framework only owns the mapping in and the
// parse out - the model can neither drop the output-format flags nor
// bypass the structure with a raw command field.

import (
	"bytes"
	"encoding/json"
	"fmt"
	"strings"
	"unicode/utf8"
)

// CommandBuilder is implemented by shaped tools whose structured args map
// onto a deterministic argv. fillCall uses it instead of the raw command
// field: the structure is the contract, and the output-format flags are
// wrapper-owned.
type CommandBuilder interface {
	BuildCommand(args json.RawMessage) ([]string, error)
}

// OutputParser turns raw tool output into the compact structured form the
// model sees. Parse failure falls back to the raw bytes (honest
// degradation): the tool ran; only the presentation degrades.
type OutputParser interface {
	ParseOutput(out []byte) ([]byte, error)
}

// Caps for one shaped tool result. The chat transcript clips anyway, but
// the parse keeps a JSONL flood from becoming one giant unclippable line.
const (
	ShapedMaxLines = 200
	ShapedMaxBytes = 32 << 10
)

// ValidateArg rejects shell metacharacters in structured fields. The argv
// is built field by field (no shell on the exec path), but a metacharacter
// inside one argv element is still never what the operator meant - reject
// it loudly instead of passing it to the tool.
func ValidateArg(field, value string) error {
	if strings.ContainsAny(value, ";`$&|<>\n\r") {
		return fmt.Errorf("%s: shell metacharacters are not allowed in structured args", field)
	}
	return nil
}

// CapJSONL converts a JSONL stream (one JSON object per line) into a
// bounded JSON array. Junk lines (scanner progress noise) are dropped;
// when the stream is not JSONL at all the raw bytes come back unchanged;
// when capped, a final string element marks the cut honestly.
func CapJSONL(out []byte, maxLines int) []byte {
	var items []json.RawMessage
	dropped := 0
	for _, line := range strings.Split(string(out), "\n") {
		line = strings.TrimSpace(line)
		if line == "" || !json.Valid([]byte(line)) {
			continue
		}
		if len(items) >= maxLines {
			dropped++
			continue
		}
		items = append(items, json.RawMessage(line))
	}
	if len(items) == 0 && dropped == 0 {
		return out
	}
	if dropped > 0 {
		items = append(items, json.RawMessage(fmt.Sprintf(`"... %d more lines omitted"`, dropped)))
	}
	b, err := json.Marshal(items)
	if err != nil {
		return out
	}
	return b
}

// CapLines converts plain-text lines (URL lists) into a deduped, bounded
// JSON string array with an honest omission marker. Non-text garbage (a
// binary blob, a single JSON document) passes through unchanged.
func CapLines(out []byte, maxLines int) []byte {
	if !utf8.Valid(out) || bytes.ContainsRune(out, 0) {
		return out // not text: hands off, passthrough unchanged
	}
	seen := map[string]bool{}
	var items []string
	dropped := 0
	for _, line := range strings.Split(string(out), "\n") {
		line = strings.TrimSpace(line)
		if line == "" || seen[line] {
			continue
		}
		seen[line] = true
		if len(items) >= maxLines {
			dropped++
			continue
		}
		items = append(items, line)
	}
	if len(items) == 0 && dropped == 0 {
		return out
	}
	if dropped > 0 {
		items = append(items, fmt.Sprintf("... %d more lines omitted", dropped))
	}
	b, err := json.Marshal(items)
	if err != nil {
		return out
	}
	return b
}

// ClipShaped bounds a parsed result to the byte cap: JSON and text alike
// get a truncation marker so the model knows the evidence continues.
func ClipShaped(out []byte) []byte {
	if len(out) <= ShapedMaxBytes {
		return out
	}
	clip := out[:ShapedMaxBytes]
	return append(clip, []byte(fmt.Sprintf("\n... truncated at %d bytes (the tool returned more)", ShapedMaxBytes))...)
}

// ValidateArgv rejects the malformed command arrays models send: no elements,
// a blank element, or the whole array packed into the first element as text.
// Each would otherwise surface as a confusing exec failure in the sandbox.
func ValidateArgv(argv []string) error {
	const want = `command must be an argv array like ["sh","-c","..."]`
	if len(argv) == 0 {
		return fmt.Errorf("%s: it is empty", want)
	}
	for i, a := range argv {
		if strings.TrimSpace(a) == "" {
			return fmt.Errorf("%s: element %d is blank (if the program needs a blank argument, quote it inside one sh -c string)", want, i)
		}
	}
	// "[" and "[ -f x ]" are the shell's test command, not an array.
	first := strings.TrimSpace(argv[0])
	if rest, ok := strings.CutPrefix(first, "["); ok && rest != "" && !strings.HasPrefix(first, "[ -") && !strings.HasPrefix(first, "[[") {
		return fmt.Errorf("%s: the array was sent as text inside a string, send a real JSON array", want)
	}
	return nil
}

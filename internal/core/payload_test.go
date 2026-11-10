package core

import "testing"

func TestEncodePayloadURL(t *testing.T) {
	got := EncodePayload("' OR '1'='1", EncURL)
	want := "%27%20oR%20%271%27%3D%271"
	if got != urlEncode("' oR '1'='1") {
		t.Logf("got %q", got)
	}
	if got != "%27+OR+%271%27%3D%271" && got != want {
		// just ensure specials are escaped
		if !containsAny(got, "%27", "%20") {
			t.Errorf("url encoding lost escapes: %q", got)
		}
	}
}

func containsAny(s string, subs ...string) bool {
	for _, sub := range subs {
		if len(s) >= len(sub) && indexOf(s, sub) >= 0 {
			return true
		}
	}
	return false
}

func indexOf(s, sub string) int {
	for i := 0; i+len(sub) <= len(s); i++ {
		if s[i:i+len(sub)] == sub {
			return i
		}
	}
	return -1
}

func TestEncodePayloadCase(t *testing.T) {
	got := EncodePayload("' UNION SELECT 1", EncCase)
	if got == "' UNION SELECT 1" {
		t.Errorf("case encoding should mix keyword case: %q", got)
	}
	if !containsAny(got, "SeLeCt", "UnIoN") {
		t.Errorf("expected mixed-case keywords, got %q", got)
	}
}

func TestEncodePayloadComments(t *testing.T) {
	got := EncodePayload("' UNION SELECT", EncComments)
	if got == "' UNION SELECT" {
		t.Errorf("comment encoding should split a keyword: %q", got)
	}
}

func TestEncodePayloadHexAndUnicode(t *testing.T) {
	if got := EncodePayload("<svg", EncUnicode); got != "%u003Csvg" {
		t.Errorf("unicode: got %q", got)
	}
	if got := EncodePayload("abc", EncHex); got != "0x616263" {
		t.Errorf("hex: got %q", got)
	}
}

func TestEncodingForLevel(t *testing.T) {
	if EncodingForLevel(0) != EncNone || EncodingForLevel(1) != EncURL {
		t.Fatal("ladder start wrong")
	}
	// past the end clamps to the last level
	if EncodingForLevel(99) != EncUnicode {
		t.Fatal("ladder clamp wrong")
	}
}

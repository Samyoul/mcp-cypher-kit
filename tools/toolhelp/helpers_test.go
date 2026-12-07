package toolhelp

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"encoding/base64"
	"strings"
	"testing"

	"github.com/modelcontextprotocol/go-sdk/mcp"
)

// decodeData tests

func TestDecodeData_Empty(t *testing.T) {
	b, err := DecodeData("hello", "")
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if string(b) != "hello" {
		t.Errorf("got %q, want %q", string(b), "hello")
	}
}

func TestDecodeData_Hex(t *testing.T) {
	b, err := DecodeData("deadbeef", "hex")
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	want := []byte{0xde, 0xad, 0xbe, 0xef}
	if string(b) != string(want) {
		t.Errorf("got %x, want %x", b, want)
	}
}

func TestDecodeData_Base64(t *testing.T) {
	input := base64.StdEncoding.EncodeToString([]byte("hello world"))
	b, err := DecodeData(input, "base64")
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if string(b) != "hello world" {
		t.Errorf("got %q, want %q", string(b), "hello world")
	}
}

func TestDecodeData_InvalidHex(t *testing.T) {
	_, err := DecodeData("zzzz", "hex")
	if err == nil {
		t.Fatal("expected error for invalid hex, got nil")
	}
}

func TestDecodeData_InvalidBase64(t *testing.T) {
	_, err := DecodeData("not!valid!base64!!!", "base64")
	if err == nil {
		t.Fatal("expected error for invalid base64, got nil")
	}
}

func TestDecodeData_UnknownEncoding(t *testing.T) {
	_, err := DecodeData("data", "rot13")
	if err == nil {
		t.Fatal("expected error for unknown encoding, got nil")
	}
	if !strings.Contains(err.Error(), "unknown encoding") {
		t.Errorf("error should mention unknown encoding, got: %v", err)
	}
}

// encodeData tests

func TestEncodeData_Hex(t *testing.T) {
	s, err := EncodeData([]byte{0xde, 0xad, 0xbe, 0xef}, "hex")
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if s != "deadbeef" {
		t.Errorf("got %q, want %q", s, "deadbeef")
	}
}

func TestEncodeData_Base64(t *testing.T) {
	s, err := EncodeData([]byte("hello world"), "base64")
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	want := base64.StdEncoding.EncodeToString([]byte("hello world"))
	if s != want {
		t.Errorf("got %q, want %q", s, want)
	}
}

func TestEncodeData_Empty(t *testing.T) {
	s, err := EncodeData([]byte("hello"), "")
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if s != "hello" {
		t.Errorf("got %q, want %q", s, "hello")
	}
}

func TestEncodeData_UnknownEncoding(t *testing.T) {
	_, err := EncodeData([]byte("data"), "rot13")
	if err == nil {
		t.Fatal("expected error for unknown encoding, got nil")
	}
	if !strings.Contains(err.Error(), "unknown encoding") {
		t.Errorf("error should mention unknown encoding, got: %v", err)
	}
}

// encode/decode roundtrip tests

func TestEncodeDecodeRoundtrip_Hex(t *testing.T) {
	original := []byte("roundtrip test data \x00\xff")
	encoded, err := EncodeData(original, "hex")
	if err != nil {
		t.Fatalf("encode error: %v", err)
	}
	decoded, err := DecodeData(encoded, "hex")
	if err != nil {
		t.Fatalf("decode error: %v", err)
	}
	if string(decoded) != string(original) {
		t.Errorf("roundtrip mismatch: got %x, want %x", decoded, original)
	}
}

func TestEncodeDecodeRoundtrip_Base64(t *testing.T) {
	original := []byte("roundtrip test data \x00\xff")
	encoded, err := EncodeData(original, "base64")
	if err != nil {
		t.Fatalf("encode error: %v", err)
	}
	decoded, err := DecodeData(encoded, "base64")
	if err != nil {
		t.Fatalf("decode error: %v", err)
	}
	if string(decoded) != string(original) {
		t.Errorf("roundtrip mismatch: got %x, want %x", decoded, original)
	}
}

// marshalPublicKey tests

func TestMarshalPublicKey_ECDSA(t *testing.T) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("failed to generate key: %v", err)
	}
	pem, err := MarshalPublicKey(key.Public())
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if !strings.HasPrefix(pem, "-----BEGIN PUBLIC KEY-----") {
		t.Errorf("expected PEM-encoded public key, got: %s", pem[:50])
	}
	if !strings.HasSuffix(strings.TrimSpace(pem), "-----END PUBLIC KEY-----") {
		t.Errorf("PEM block not properly terminated: %s", pem)
	}
}

func TestMarshalPublicKey_Unsupported(t *testing.T) {
	_, err := MarshalPublicKey("not a key")
	if err == nil {
		t.Fatal("expected error for unsupported key type, got nil")
	}
}

// errResult / textResult tests

func TestErrResult(t *testing.T) {
	result, _, err := ErrResult("something went wrong")
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if !result.IsError {
		t.Error("IsError should be true")
	}
	if len(result.Content) == 0 {
		t.Fatal("expected content, got none")
	}
}

func TestTextResult(t *testing.T) {
	result, _, err := TextResult(map[string]any{"key": "value"})
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if result.IsError {
		t.Error("IsError should be false")
	}
	if len(result.Content) == 0 {
		t.Fatal("expected content, got none")
	}
}

func TestTextResult_ContainsJSON(t *testing.T) {
	result, _, _ := TextResult(map[string]any{"hello": "world"})
	text := result.Content[0].(*mcp.TextContent).Text
	if !strings.Contains(text, `"hello"`) || !strings.Contains(text, `"world"`) {
		t.Errorf("expected JSON output, got: %s", text)
	}
}

// --- CurveAdvisoryWarning ---

func TestCurveAdvisoryWarning_KnownVulnerable_HaveStrongWarning(t *testing.T) {
	for _, curve := range []string{CurveP256, CurveEd25519, CurveX25519} {
		got := CurveAdvisoryWarning(curve)
		if got == "" {
			t.Errorf("curve %q: expected strong warning, got empty", curve)
		}
		if !strings.Contains(got, "flagged") {
			t.Errorf("curve %q: strong warning should contain 'flagged', got %q", curve, got)
		}
		if !strings.Contains(got, "ML-") {
			t.Errorf("curve %q: strong warning should mention ML-DSA/ML-KEM, got %q", curve, got)
		}
	}
}

func TestCurveAdvisoryWarning_Interim_HaveSoftNote(t *testing.T) {
	for _, curve := range []string{CurveP384, CurveP521} {
		got := CurveAdvisoryWarning(curve)
		if got == "" {
			t.Errorf("curve %q: expected soft note, got empty", curve)
		}
		if !strings.Contains(got, "interim") {
			t.Errorf("curve %q: soft note should contain 'interim', got %q", curve, got)
		}
		if !strings.Contains(got, "ML-") {
			t.Errorf("curve %q: soft note should mention ML-DSA/ML-KEM, got %q", curve, got)
		}
	}
}

func TestCurveAdvisoryWarning_TierNotCrossed(t *testing.T) {
	// Strong-tier curves must not get the soft-tier wording and vice versa.
	for _, curve := range []string{CurveP256, CurveEd25519, CurveX25519} {
		got := CurveAdvisoryWarning(curve)
		if strings.Contains(got, "interim") {
			t.Errorf("strong curve %q should not say 'interim', got %q", curve, got)
		}
	}
	for _, curve := range []string{CurveP384, CurveP521} {
		got := CurveAdvisoryWarning(curve)
		if strings.Contains(got, "flagged") {
			t.Errorf("soft curve %q should not say 'flagged', got %q", curve, got)
		}
	}
}

func TestCurveAdvisoryWarning_Unaffected_Empty(t *testing.T) {
	// None of these must produce a warning -- false positive check.
	unaffected := []string{
		"",             // empty
		"p-256",        // lowercase -- case-sensitive by design
		"ed25519",      // lowercase (GPG label, not canonical name)
		"x25519",       // lowercase
		"P-256K",       // secp256k1, NOT P-256
		"P-256 ",       // trailing space
		" P-256",       // leading space
		"secp256r1",    // OpenSSL alias for P-256, not Go's canonical name
		"prime256v1",   // Another OpenSSL alias
		"RSA",
		"X25519-hybrid",
		"Ed25519-ML-DSA", // hypothetical composite name
	}
	for _, curve := range unaffected {
		got := CurveAdvisoryWarning(curve)
		if got != "" {
			t.Errorf("curve %q: expected empty (no warning), got %q", curve, got)
		}
	}
}

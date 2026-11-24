package crypto

import (
	"encoding/hex"
	"encoding/json"
	"testing"

	"github.com/modelcontextprotocol/go-sdk/mcp"
)

func hmacResultJSON(t *testing.T, result *mcp.CallToolResult) map[string]any {
	t.Helper()
	raw := result.Content[0].(*mcp.TextContent).Text
	var out map[string]any
	if err := json.Unmarshal([]byte(raw), &out); err != nil {
		t.Fatalf("unmarshal result: %v", err)
	}
	return out
}

func TestHandleHMAC_Compute_SHA256(t *testing.T) {
	t.Setenv("TEST_SECRET", "my-secret")
	args := hmacArgs{Data: "hello world", SecretEnv: "TEST_SECRET"}
	result, _, err := handleHMAC(nil, nil, args)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if result.IsError {
		t.Fatalf("unexpected error result: %v", result.Content)
	}
	out := hmacResultJSON(t, result)
	if out["mac"] == "" {
		t.Error("expected non-empty mac")
	}
	if out["algorithm"] != "sha256" {
		t.Errorf("expected algorithm sha256, got %q", out["algorithm"])
	}
}

func TestHandleHMAC_KnownVector_SHA256(t *testing.T) {
	// RFC 4231 test vector #1: key=0x0b*20, data="Hi There"
	t.Setenv("TEST_SECRET", string([]byte{
		0x0b, 0x0b, 0x0b, 0x0b, 0x0b, 0x0b, 0x0b, 0x0b, 0x0b, 0x0b,
		0x0b, 0x0b, 0x0b, 0x0b, 0x0b, 0x0b, 0x0b, 0x0b, 0x0b, 0x0b,
	}))
	args := hmacArgs{
		Data:      hex.EncodeToString([]byte("Hi There")),
		Encoding:  "hex",
		SecretEnv: "TEST_SECRET",
		Algorithm: "sha256",
	}
	result, _, err := handleHMAC(nil, nil, args)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	out := hmacResultJSON(t, result)
	want := "b0344c61d8db38535ca8afceaf0bf12b881dc200c9833da726e9376c2e32cff7"
	if out["mac"] != want {
		t.Errorf("mac mismatch: got %q, want %q", out["mac"], want)
	}
}

func TestHandleHMAC_Verify_Valid(t *testing.T) {
	t.Setenv("TEST_SECRET", "my-secret")
	// Compute the tag first.
	r1, _, _ := handleHMAC(nil, nil, hmacArgs{Data: "hello", SecretEnv: "TEST_SECRET"})
	computed := hmacResultJSON(t, r1)["mac"].(string)

	// Verify with the correct tag.
	result, _, err := handleHMAC(nil, nil, hmacArgs{Data: "hello", SecretEnv: "TEST_SECRET", Tag: computed})
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	out := hmacResultJSON(t, result)
	if out["valid"] != true {
		t.Errorf("expected valid=true, got %v", out["valid"])
	}
}

func TestHandleHMAC_Verify_Invalid(t *testing.T) {
	t.Setenv("TEST_SECRET", "my-secret")
	args := hmacArgs{
		Data:      "hello",
		SecretEnv: "TEST_SECRET",
		Tag:       "0000000000000000000000000000000000000000000000000000000000000000",
	}
	result, _, err := handleHMAC(nil, nil, args)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	out := hmacResultJSON(t, result)
	if out["valid"] != false {
		t.Errorf("expected valid=false, got %v", out["valid"])
	}
}

func TestHandleHMAC_Algorithms(t *testing.T) {
	t.Setenv("TEST_SECRET", "key")
	for _, alg := range []string{"sha256", "sha512", "sha1"} {
		result, _, err := handleHMAC(nil, nil, hmacArgs{Data: "data", SecretEnv: "TEST_SECRET", Algorithm: alg})
		if err != nil {
			t.Fatalf("%s: unexpected error: %v", alg, err)
		}
		if result.IsError {
			t.Fatalf("%s: unexpected error result", alg)
		}
		out := hmacResultJSON(t, result)
		if out["mac"] == "" {
			t.Errorf("%s: expected non-empty mac", alg)
		}
	}
}

func TestHandleHMAC_UnknownAlgorithm(t *testing.T) {
	t.Setenv("TEST_SECRET", "key")
	result, _, err := handleHMAC(nil, nil, hmacArgs{Data: "data", SecretEnv: "TEST_SECRET", Algorithm: "md5"})
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if !result.IsError {
		t.Error("expected error result for unknown algorithm")
	}
}

func TestHandleHMAC_MissingSecretEnv(t *testing.T) {
	result, _, err := handleHMAC(nil, nil, hmacArgs{Data: "data", SecretEnv: ""})
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if !result.IsError {
		t.Error("expected error result when secret_env is empty")
	}
}

func TestHandleHMAC_UnsetEnvVar(t *testing.T) {
	t.Setenv("NONEXISTENT_HMAC_SECRET", "")
	result, _, err := handleHMAC(nil, nil, hmacArgs{Data: "data", SecretEnv: "NONEXISTENT_HMAC_SECRET"})
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if !result.IsError {
		t.Error("expected error result for unset env var")
	}
}

func TestHandleHMAC_Base64Output(t *testing.T) {
	t.Setenv("TEST_SECRET", "key")
	result, _, err := handleHMAC(nil, nil, hmacArgs{Data: "data", SecretEnv: "TEST_SECRET", OutputEncoding: "base64"})
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if result.IsError {
		t.Fatalf("unexpected error result")
	}
	out := hmacResultJSON(t, result)
	if out["mac"] == "" {
		t.Error("expected non-empty mac")
	}
}

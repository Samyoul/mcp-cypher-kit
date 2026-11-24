package crypto

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"testing"

	"github.com/modelcontextprotocol/go-sdk/mcp"
)

var rawJSONHash = json.RawMessage(`{
	"data": "hello"
}`)

// Known-good digests for the empty string, verified against reference implementations.
var emptyDigests = map[string]string{
	"sha1":       "da39a3ee5e6b4b0d3255bfef95601890afd80709",
	"sha256":     "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
	"sha384":     "38b060a751ac96384cd9327eb1b1e36a21fdb71114be07434c0cc7bf63f6e1da274edebfe76f65fbd51ad2f14898b95b",
	"sha512":     "cf83e1357eefb8bdf1542850d66d8007d620e4050b5715dc83f4a921d36ce9ce47d0d13c5d85f2b0ff8318d2877eec2f63b931bd47417a81a538327af927da3e",
	"keccak256":  "c5d2460186f7233c927e7db2dcc703c0e500b653ca82273b7bfad8045d85a470",
	"blake2b256": "0e5751c026e543b2e8ab2eb06099daa1d1e5df47778f7787faab45cdf12fe3a8",
}

// Known-good digests for "hello", verified against reference implementations.
// keccak256 uses the Ethereum-compatible variant (NOT sha3-256).
var helloDigests = map[string]string{
	"sha1":       "aaf4c61ddcc5e8a2dabede0f3b482cd9aea9434d",
	"sha256":     "2cf24dba5fb0a30e26e83b2ac5b9e29e1b161e5c1fa7425e73043362938b9824",
	"sha384":     "59e1748777448c69de6b800d7a33bbfb9ff1b463e44354c3553bcdb9c666fa90125a3c79f90397bdf5f6a13de828684f",
	"sha512":     "9b71d224bd62f3785d96d46ad3ea3d73319bfbc2890caadae2dff72519673ca72323c3d99ba5c11d7c7acc6e14b8c5da0c4663475c2e5c3adef46f73bcdec043",
	"keccak256":  "1c8aff950685c2ed4bc3174f3472287b56d9517b9c948127319a09a7a36deac8",
	"blake2b256": "324dcf027dd4a30a932c441f365a25e86b173defa4b8e58948253471b81b72cf",
}

func mustDecodeHex(s string) []byte {
	b, err := hex.DecodeString(s)
	if err != nil {
		panic(err)
	}
	return b
}

func TestHashData_KnownValues(t *testing.T) {
	for alg, wantHex := range emptyDigests {
		got, err := hashData([]byte{}, alg)
		if err != nil {
			t.Errorf("%s: unexpected error: %v", alg, err)
			continue
		}
		if !bytes.Equal(got, mustDecodeHex(wantHex)) {
			t.Errorf("%s: got %x, want %s", alg, got, wantHex)
		}
	}
}

func TestHashData_HelloKnownValues(t *testing.T) {
	for alg, wantHex := range helloDigests {
		got, err := hashData([]byte("hello"), alg)
		if err != nil {
			t.Errorf("%s: unexpected error: %v", alg, err)
			continue
		}
		if !bytes.Equal(got, mustDecodeHex(wantHex)) {
			t.Errorf("%s: got %x, want %s", alg, got, wantHex)
		}
	}
}

func TestHashData_DigestLengths(t *testing.T) {
	lengths := map[string]int{
		"sha1":       20,
		"sha256":     32,
		"sha384":     48,
		"sha512":     64,
		"keccak256":  32,
		"blake2b256": 32,
	}
	for alg, wantLen := range lengths {
		got, err := hashData([]byte("test"), alg)
		if err != nil {
			t.Errorf("%s: unexpected error: %v", alg, err)
			continue
		}
		if len(got) != wantLen {
			t.Errorf("%s: digest length %d, want %d", alg, len(got), wantLen)
		}
	}
}

func TestHashData_UnknownAlgorithm(t *testing.T) {
	_, err := hashData([]byte("test"), "md5")
	if err == nil {
		t.Fatal("expected error for unknown algorithm, got nil")
	}
}

func TestHashData_Deterministic(t *testing.T) {
	for _, alg := range []string{"sha256", "sha512", "keccak256", "blake2b256"} {
		a, _ := hashData([]byte("same input"), alg)
		b, _ := hashData([]byte("same input"), alg)
		if !bytes.Equal(a, b) {
			t.Errorf("%s: same input produced different digests", alg)
		}
	}
}

func TestHashData_DifferentInputs(t *testing.T) {
	for _, alg := range []string{"sha256", "sha512", "keccak256", "blake2b256"} {
		a, _ := hashData([]byte("input one"), alg)
		b, _ := hashData([]byte("input two"), alg)
		if bytes.Equal(a, b) {
			t.Errorf("%s: different inputs produced identical digests", alg)
		}
	}
}

func TestHashBytes_ReturnsNilOnUnknown(t *testing.T) {
	got := hashBytes([]byte("test"), "unknown")
	if got != nil {
		t.Errorf("expected nil for unknown algorithm, got %x", got)
	}
}

// --- handleHash ---

func TestHash_DefaultAlgorithms(t *testing.T) {
	result, _, err := handleHash(context.Background(), nil, hashArgs{Data: "hello"})
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if result.IsError {
		t.Fatalf("unexpected error result: %s", result.Content[0].(*mcp.TextContent).Text)
	}
	var out map[string]any
	if err := json.Unmarshal([]byte(result.Content[0].(*mcp.TextContent).Text), &out); err != nil {
		t.Fatalf("unmarshal: %v", err)
	}
	for _, alg := range []string{"sha256", "sha512", "keccak256", "blake2b256"} {
		if _, ok := out[alg]; !ok {
			t.Errorf("expected key %q in default output", alg)
		}
	}
	// sha1 is NOT in the default set
	if _, ok := out["sha1"]; ok {
		t.Error("sha1 should not appear in default output")
	}
	// verify sha256 value matches known digest
	if out["sha256"] != helloDigests["sha256"] {
		t.Errorf("sha256 mismatch: got %v, want %s", out["sha256"], helloDigests["sha256"])
	}
}

func TestHash_SubsetAlgorithms(t *testing.T) {
	result, _, err := handleHash(context.Background(), nil, hashArgs{
		Data:       "hello",
		Algorithms: []string{"sha256"},
	})
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	var out map[string]any
	if err := json.Unmarshal([]byte(result.Content[0].(*mcp.TextContent).Text), &out); err != nil {
		t.Fatalf("unmarshal: %v", err)
	}
	if _, ok := out["sha256"]; !ok {
		t.Error("expected sha256 in output")
	}
	for _, alg := range []string{"sha512", "keccak256", "blake2b256"} {
		if _, ok := out[alg]; ok {
			t.Errorf("unexpected key %q when only sha256 requested", alg)
		}
	}
}

func TestHash_HexInputEncoding(t *testing.T) {
	helloHex := hex.EncodeToString([]byte("hello"))
	result, _, err := handleHash(context.Background(), nil, hashArgs{
		Data:       helloHex,
		Encoding:   "hex",
		Algorithms: []string{"sha256"},
	})
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	var out map[string]any
	if err := json.Unmarshal([]byte(result.Content[0].(*mcp.TextContent).Text), &out); err != nil {
		t.Fatalf("unmarshal: %v", err)
	}
	if out["sha256"] != helloDigests["sha256"] {
		t.Errorf("hex-encoded input: sha256 mismatch: got %v, want %s", out["sha256"], helloDigests["sha256"])
	}
}

func TestHash_Base64InputEncoding(t *testing.T) {
	helloB64 := base64.StdEncoding.EncodeToString([]byte("hello"))
	result, _, err := handleHash(context.Background(), nil, hashArgs{
		Data:       helloB64,
		Encoding:   "base64",
		Algorithms: []string{"sha256"},
	})
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	var out map[string]any
	if err := json.Unmarshal([]byte(result.Content[0].(*mcp.TextContent).Text), &out); err != nil {
		t.Fatalf("unmarshal: %v", err)
	}
	if out["sha256"] != helloDigests["sha256"] {
		t.Errorf("base64-encoded input: sha256 mismatch: got %v, want %s", out["sha256"], helloDigests["sha256"])
	}
}

func TestHash_Base64OutputEncoding(t *testing.T) {
	result, _, err := handleHash(context.Background(), nil, hashArgs{
		Data:           "hello",
		OutputEncoding: "base64",
		Algorithms:     []string{"sha256"},
	})
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	var out map[string]any
	if err := json.Unmarshal([]byte(result.Content[0].(*mcp.TextContent).Text), &out); err != nil {
		t.Fatalf("unmarshal: %v", err)
	}
	val, ok := out["sha256"].(string)
	if !ok {
		t.Fatalf("expected string sha256 value, got %T", out["sha256"])
	}
	decoded, err := base64.StdEncoding.DecodeString(val)
	if err != nil {
		t.Fatalf("sha256 output is not valid base64: %v", err)
	}
	if !bytes.Equal(decoded, mustDecodeHex(helloDigests["sha256"])) {
		t.Errorf("base64 output decodes to wrong digest: %x", decoded)
	}
}

func TestHash_InvalidInputEncoding(t *testing.T) {
	result, _, err := handleHash(context.Background(), nil, hashArgs{
		Data:     "hello",
		Encoding: "rot13",
	})
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if !result.IsError {
		t.Error("expected error result for unknown input encoding")
	}
}

func TestHash_UnknownAlgorithm(t *testing.T) {
	result, _, err := handleHash(context.Background(), nil, hashArgs{
		Data:       "hello",
		Algorithms: []string{"md5"},
	})
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if !result.IsError {
		t.Error("expected error result for unknown algorithm")
	}
}

func TestHash_E2E_RawJSON(t *testing.T) {
	cs := newTestServer(t)

	res, err := cs.CallTool(context.Background(), &mcp.CallToolParams{
		Name:      "hash",
		Arguments: rawJSONHash,
	})
	if err != nil {
		t.Fatalf("CallTool: %v", err)
	}
	if res.IsError {
		t.Fatalf("tool error: %s", res.Content[0].(*mcp.TextContent).Text)
	}
	var out map[string]any
	if err := json.Unmarshal([]byte(res.Content[0].(*mcp.TextContent).Text), &out); err != nil {
		t.Fatalf("unmarshal: %v", err)
	}
	if out["sha256"] != helloDigests["sha256"] {
		t.Errorf("e2e sha256 mismatch: got %v, want %s", out["sha256"], helloDigests["sha256"])
	}
}

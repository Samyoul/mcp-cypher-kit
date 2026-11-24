package tools_test

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"encoding/pem"
	"math/big"
	"net"
	"os"
	"testing"
	"time"
)

// withTempRegistry redirects the config path to a temp directory for the
// duration of the test, so key registry calls do not touch the real config.
func withTempRegistry(t *testing.T) {
	t.Helper()
	t.Setenv("HOME", t.TempDir())
}

// makeTestCertPEM generates a self-signed ECDSA PEM certificate for testing.
func makeTestCertPEM(t *testing.T) string {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("generateKey: %v", err)
	}
	template := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "test.example.com"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(24 * time.Hour),
		DNSNames:     []string{"test.example.com"},
		IPAddresses:  []net.IP{net.ParseIP("127.0.0.1")},
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	if err != nil {
		t.Fatalf("createCertificate: %v", err)
	}
	return string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}))
}

// pemECDSAKey generates a PEM-encoded ECDSA P-256 private key for testing.
func pemECDSAKey(t *testing.T) string {
	t.Helper()
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("generate ecdsa key: %v", err)
	}
	der, err := x509.MarshalECPrivateKey(priv)
	if err != nil {
		t.Fatalf("marshal ecdsa key: %v", err)
	}
	return string(pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: der}))
}

// --- hash ---

func TestE2E_Hash_Basic(t *testing.T) {
	cs := newTestServer(t)
	res := callTool(t, cs, "hash", map[string]any{"data": "hello"})
	if res.IsError {
		t.Fatalf("unexpected error: %s", textOf(t, res))
	}
	out := unmarshalResult(t, res)
	if _, ok := out["sha256"]; !ok {
		t.Error("expected sha256 key in result")
	}
	if _, ok := out["sha512"]; !ok {
		t.Error("expected sha512 key in result")
	}
}

func TestE2E_Hash_HexInput(t *testing.T) {
	cs := newTestServer(t)
	// Hex-encode "hello" and hash it; result should equal hashing "hello" directly.
	hexData := hex.EncodeToString([]byte("hello"))
	res := callTool(t, cs, "hash", map[string]any{
		"data":       hexData,
		"encoding":   "hex",
		"algorithms": []string{"sha256"},
	})
	if res.IsError {
		t.Fatalf("unexpected error: %s", textOf(t, res))
	}
	out := unmarshalResult(t, res)
	sum := sha256.Sum256([]byte("hello"))
	want := hex.EncodeToString(sum[:])
	if out["sha256"] != want {
		t.Errorf("sha256 = %v, want %q", out["sha256"], want)
	}
}

func TestE2E_Hash_Base64Output(t *testing.T) {
	cs := newTestServer(t)
	res := callTool(t, cs, "hash", map[string]any{
		"data":            "hello",
		"algorithms":      []string{"sha256"},
		"output_encoding": "base64",
	})
	if res.IsError {
		t.Fatalf("unexpected error: %s", textOf(t, res))
	}
	out := unmarshalResult(t, res)
	v, ok := out["sha256"].(string)
	if !ok || v == "" {
		t.Errorf("expected non-empty base64 sha256, got %v", out["sha256"])
	}
}

// --- hmac ---

func TestE2E_HMAC_SecretFromEnv(t *testing.T) {
	t.Setenv("TEST_HMAC_SECRET", "supersecret")
	cs := newTestServer(t)
	res := callTool(t, cs, "hmac", map[string]any{
		"data":       "hello",
		"secret_env": "TEST_HMAC_SECRET",
	})
	if res.IsError {
		t.Fatalf("unexpected error: %s", textOf(t, res))
	}
	out := unmarshalResult(t, res)
	mac, ok := out["mac"].(string)
	if !ok || mac == "" {
		t.Errorf("expected non-empty mac, got %v", out["mac"])
	}
	if out["algorithm"] != "sha256" {
		t.Errorf("expected algorithm=sha256, got %v", out["algorithm"])
	}
}

func TestE2E_HMAC_SecretEnvNotSet(t *testing.T) {
	os.Unsetenv("MISSING_SECRET_ENV")
	cs := newTestServer(t)
	res := callTool(t, cs, "hmac", map[string]any{
		"data":       "hello",
		"secret_env": "MISSING_SECRET_ENV",
	})
	if !res.IsError {
		t.Error("expected error result when secret_env is not set")
	}
}

func TestE2E_HMAC_TagVerification(t *testing.T) {
	t.Setenv("TEST_HMAC_SECRET2", "mykey")
	cs := newTestServer(t)
	// First call: get the MAC.
	res1 := callTool(t, cs, "hmac", map[string]any{
		"data":       "hello",
		"secret_env": "TEST_HMAC_SECRET2",
	})
	if res1.IsError {
		t.Fatalf("unexpected error: %s", textOf(t, res1))
	}
	mac := unmarshalResult(t, res1)["mac"].(string)

	// Second call: provide MAC as tag for verification.
	res2 := callTool(t, cs, "hmac", map[string]any{
		"data":       "hello",
		"secret_env": "TEST_HMAC_SECRET2",
		"tag":        mac,
	})
	if res2.IsError {
		t.Fatalf("unexpected error: %s", textOf(t, res2))
	}
	out := unmarshalResult(t, res2)
	if out["valid"] != true {
		t.Errorf("expected valid=true for matching tag, got %v", out["valid"])
	}
}

// --- merkle_verify ---

// TestE2E_MerkleVerify_LeafIsRaw exercises the adapter's leaf_is_raw path:
// the adapter hashes the raw leaf before calling VerifyMerkle.
func TestE2E_MerkleVerify_LeafIsRaw(t *testing.T) {
	cs := newTestServer(t)
	// Single-element tree: root == sha256(leaf).
	leafData := "hello"
	sum := sha256.Sum256([]byte(leafData))
	rootHex := hex.EncodeToString(sum[:])

	res := callTool(t, cs, "merkle_verify", map[string]any{
		"leaf":         leafData,
		"leaf_is_raw":  true,
		"proof":        []any{},
		"root":         rootHex,
		"hash_algorithm": "sha256",
	})
	if res.IsError {
		t.Fatalf("unexpected error: %s", textOf(t, res))
	}
	out := unmarshalResult(t, res)
	if out["valid"] != true {
		t.Errorf("expected valid=true for single-element tree with leaf_is_raw, got %v", out["valid"])
	}
}

func TestE2E_MerkleVerify_InvalidLeafHex(t *testing.T) {
	cs := newTestServer(t)
	sum := sha256.Sum256([]byte("hello"))
	res := callTool(t, cs, "merkle_verify", map[string]any{
		"leaf":  "ZZZZZZ",
		"proof": []any{},
		"root":  hex.EncodeToString(sum[:]),
	})
	if !res.IsError {
		t.Error("expected error result for invalid leaf hex")
	}
}

func TestE2E_MerkleVerify_InvalidRootHex(t *testing.T) {
	cs := newTestServer(t)
	sum := sha256.Sum256([]byte("hello"))
	res := callTool(t, cs, "merkle_verify", map[string]any{
		"leaf":  hex.EncodeToString(sum[:]),
		"proof": []any{},
		"root":  "ZZZZZZ",
	})
	if !res.IsError {
		t.Error("expected error result for invalid root hex")
	}
}

// --- jwt_verify mutual exclusion ---

func TestE2E_JWTVerify_NeitherKey(t *testing.T) {
	cs := newTestServer(t)
	res := callTool(t, cs, "jwt_verify", map[string]any{
		"token": "header.payload.sig",
	})
	if !res.IsError {
		t.Error("expected error result when neither jwks_url nor public_key_pem is provided")
	}
}

func TestE2E_JWTVerify_BothKeys(t *testing.T) {
	cs := newTestServer(t)
	res := callTool(t, cs, "jwt_verify", map[string]any{
		"token":          "header.payload.sig",
		"jwks_url":       "http://example.com/jwks",
		"public_key_pem": "-----BEGIN PUBLIC KEY-----\n-----END PUBLIC KEY-----",
	})
	if !res.IsError {
		t.Error("expected error result when both jwks_url and public_key_pem are provided")
	}
}

// --- cert_inspect single vs chain ---

func TestE2E_CertInspect_SinglePEM(t *testing.T) {
	cs := newTestServer(t)
	certPEM := makeTestCertPEM(t)
	res := callTool(t, cs, "cert_inspect", map[string]any{"cert": certPEM})
	if res.IsError {
		t.Fatalf("unexpected error: %s", textOf(t, res))
	}
	out := unmarshalResult(t, res)
	// Single cert returns a flat map with "subject", not a "chain_length" wrapper.
	if _, ok := out["subject"]; !ok {
		t.Error("expected flat map with 'subject' for single cert")
	}
	if _, ok := out["chain_length"]; ok {
		t.Error("unexpected 'chain_length' in single cert response")
	}
}

func TestE2E_CertInspect_ChainPEM(t *testing.T) {
	cs := newTestServer(t)
	chainPEM := makeTestCertPEM(t) + makeTestCertPEM(t)
	res := callTool(t, cs, "cert_inspect", map[string]any{"cert": chainPEM})
	if res.IsError {
		t.Fatalf("unexpected error: %s", textOf(t, res))
	}
	out := unmarshalResult(t, res)
	if out["chain_length"] != float64(2) {
		t.Errorf("expected chain_length=2, got %v", out["chain_length"])
	}
	if _, ok := out["certs"]; !ok {
		t.Error("expected 'certs' key for chain response")
	}
}

// --- key registry flow ---

func TestE2E_KeyRegistry_Flow(t *testing.T) {
	withTempRegistry(t)
	cs := newTestServer(t)

	// Register a key.
	res := callTool(t, cs, "key_register", map[string]any{
		"name": "e2e-key",
		"type": "env",
		"ref":  "MY_SECRET_KEY",
	})
	if res.IsError {
		t.Fatalf("key_register error: %s", textOf(t, res))
	}
	out := unmarshalResult(t, res)
	if out["action"] != "registered" {
		t.Errorf("expected action=registered, got %v", out["action"])
	}

	// List: should have count=1.
	res = callTool(t, cs, "key_list", map[string]any{})
	if res.IsError {
		t.Fatalf("key_list error: %s", textOf(t, res))
	}
	out = unmarshalResult(t, res)
	if out["count"] != float64(1) {
		t.Errorf("expected count=1, got %v", out["count"])
	}

	// Remove.
	res = callTool(t, cs, "key_remove", map[string]any{"name": "e2e-key"})
	if res.IsError {
		t.Fatalf("key_remove error: %s", textOf(t, res))
	}

	// List again: should be empty.
	res = callTool(t, cs, "key_list", map[string]any{})
	if res.IsError {
		t.Fatalf("key_list (empty) error: %s", textOf(t, res))
	}
	out = unmarshalResult(t, res)
	if out["count"] != float64(0) {
		t.Errorf("expected count=0 after remove, got %v", out["count"])
	}
}

// --- key ops encoding ---

// TestE2E_KeySign_HexSignature registers an env-backed ECDSA key, signs data,
// and verifies the adapter returns a hex-encoded signature field.
func TestE2E_KeySign_HexSignature(t *testing.T) {
	withTempRegistry(t)
	t.Setenv("E2E_ECDSA_KEY", pemECDSAKey(t))
	cs := newTestServer(t)

	// Register the key.
	res := callTool(t, cs, "key_register", map[string]any{
		"name": "e2e-sign-key",
		"type": "env",
		"ref":  "E2E_ECDSA_KEY",
	})
	if res.IsError {
		t.Fatalf("key_register error: %s", textOf(t, res))
	}

	// Sign data.
	res = callTool(t, cs, "key_sign", map[string]any{
		"key_name": "e2e-sign-key",
		"data":     "test data",
	})
	if res.IsError {
		t.Fatalf("key_sign error: %s", textOf(t, res))
	}
	out := unmarshalResult(t, res)
	sig, ok := out["signature"].(string)
	if !ok || sig == "" {
		t.Fatalf("expected non-empty signature, got %v", out["signature"])
	}

	// Verify the signature using the same key.
	res = callTool(t, cs, "key_verify", map[string]any{
		"key_name":  "e2e-sign-key",
		"data":      "test data",
		"signature": sig,
	})
	if res.IsError {
		t.Fatalf("key_verify error: %s", textOf(t, res))
	}
	out = unmarshalResult(t, res)
	if out["verified"] != true {
		t.Errorf("expected verified=true, got %v", out["verified"])
	}
}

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
	"os/exec"
	"path/filepath"
	"strings"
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

// pemKeyPair generates a PEM ECDSA P-256 private key and its corresponding public key.
func pemKeyPair(t *testing.T) (privPEM, pubPEM string) {
	t.Helper()
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("generate ecdsa key: %v", err)
	}
	privDER, err := x509.MarshalECPrivateKey(priv)
	if err != nil {
		t.Fatalf("marshal ec private key: %v", err)
	}
	pubDER, err := x509.MarshalPKIXPublicKey(&priv.PublicKey)
	if err != nil {
		t.Fatalf("marshal public key: %v", err)
	}
	privPEM = string(pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: privDER}))
	pubPEM = string(pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: pubDER}))
	return
}

// writeTempFile writes content to a temp file and returns its path.
func writeTempFile(t *testing.T, content string) string {
	t.Helper()
	f, err := os.CreateTemp("", "file-sign-test-*")
	if err != nil {
		t.Fatalf("create temp file: %v", err)
	}
	if _, err := f.WriteString(content); err != nil {
		t.Fatalf("write temp file: %v", err)
	}
	f.Close()
	t.Cleanup(func() { os.Remove(f.Name()) })
	return f.Name()
}

// generatePGPPublicKey generates a fresh PGP public key block in an isolated
// temp keyring without modifying GNUPGHOME, suitable for use as a wrong-key
// in verification tests.
func generatePGPPublicKey(t *testing.T) string {
	t.Helper()
	if _, err := exec.LookPath("gpg"); err != nil {
		t.Skip("gpg not in PATH")
	}
	gnupgHome, err := os.MkdirTemp("/tmp", "gpgtest-wrongkey")
	if err != nil {
		t.Fatalf("MkdirTemp: %v", err)
	}
	if err := os.Chmod(gnupgHome, 0o700); err != nil {
		t.Fatalf("chmod gnupghome: %v", err)
	}
	t.Cleanup(func() {
		exec.Command("gpgconf", "--homedir", gnupgHome, "--kill", "gpg-agent").Run() //nolint:errcheck
		os.RemoveAll(gnupgHome)
	})

	batchFile := filepath.Join(gnupgHome, "keygen.batch")
	batch := "%no-protection\nKey-Type: RSA\nKey-Length: 2048\nSubkey-Type: RSA\nSubkey-Length: 2048\nName-Real: Wrong Key\nName-Email: wrong@example.com\nExpire-Date: 0\n%commit\n"
	if err := os.WriteFile(batchFile, []byte(batch), 0o600); err != nil {
		t.Fatalf("write batch file: %v", err)
	}
	if out, err := exec.Command("gpg", "--homedir", gnupgHome, "--batch", "--gen-key", batchFile).CombinedOutput(); err != nil {
		t.Fatalf("gpg gen-key: %v: %s", err, out)
	}

	out, err := exec.Command("gpg", "--homedir", gnupgHome, "--export", "--armor").Output()
	if err != nil {
		t.Fatalf("gpg export: %v", err)
	}
	return string(out)
}

// setupGPGE2EKey creates a temporary GPG keyring with an unprotected test key,
// sets GNUPGHOME for the duration of the test, and returns the fingerprint and
// armored public key block.
func setupGPGE2EKey(t *testing.T) (fingerprint, pgpPublicKey string) {
	t.Helper()
	if _, err := exec.LookPath("gpg"); err != nil {
		t.Skip("gpg not in PATH")
	}
	gnupgHome, err := os.MkdirTemp("/tmp", "gpgtest-e2e")
	if err != nil {
		t.Fatalf("MkdirTemp: %v", err)
	}
	if err := os.Chmod(gnupgHome, 0o700); err != nil {
		t.Fatalf("chmod gnupghome: %v", err)
	}
	t.Cleanup(func() {
		exec.Command("gpgconf", "--homedir", gnupgHome, "--kill", "gpg-agent").Run() //nolint:errcheck
		os.RemoveAll(gnupgHome)
	})
	t.Setenv("GNUPGHOME", gnupgHome)

	batchFile := filepath.Join(gnupgHome, "keygen.batch")
	batch := "%no-protection\nKey-Type: RSA\nKey-Length: 2048\nSubkey-Type: RSA\nSubkey-Length: 2048\nName-Real: E2E Test\nName-Email: e2e@example.com\nExpire-Date: 0\n%commit\n"
	if err := os.WriteFile(batchFile, []byte(batch), 0o600); err != nil {
		t.Fatalf("write batch file: %v", err)
	}
	if out, err := exec.Command("gpg", "--batch", "--gen-key", batchFile).CombinedOutput(); err != nil {
		t.Fatalf("gpg gen-key: %v: %s", err, out)
	}

	out, err := exec.Command("gpg", "--list-keys", "--with-colons").Output()
	if err != nil {
		t.Fatalf("gpg list-keys: %v", err)
	}
	for _, line := range strings.Split(string(out), "\n") {
		if strings.HasPrefix(line, "fpr:") {
			parts := strings.Split(line, ":")
			if len(parts) >= 10 && parts[9] != "" {
				fingerprint = parts[9]
				break
			}
		}
	}
	if fingerprint == "" {
		t.Fatal("could not find fingerprint")
	}

	pubOut, err := exec.Command("gpg", "--export", "--armor", fingerprint).Output()
	if err != nil {
		t.Fatalf("gpg export: %v", err)
	}
	pgpPublicKey = string(pubOut)
	return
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

// --- file_sign ---

func TestE2E_FileSign_ECDSAKey(t *testing.T) {
	withTempRegistry(t)
	privPEM, _ := pemKeyPair(t)
	t.Setenv("E2E_FILE_SIGN_KEY", privPEM)
	cs := newTestServer(t)
	path := writeTempFile(t, "hello world")

	callTool(t, cs, "key_register", map[string]any{"name": "fs-key", "type": "env", "ref": "E2E_FILE_SIGN_KEY"})

	res := callTool(t, cs, "file_sign", map[string]any{"path": path, "key_name": "fs-key"})
	if res.IsError {
		t.Fatalf("file_sign error: %s", textOf(t, res))
	}
	out := unmarshalResult(t, res)
	if out["hash"] == "" {
		t.Error("expected non-empty hash")
	}
	if out["signature"] == "" {
		t.Error("expected non-empty signature")
	}
	if out["hash_algorithm"] != "sha256" {
		t.Errorf("expected hash_algorithm=sha256, got %v", out["hash_algorithm"])
	}
	if out["key_type"] != "env" {
		t.Errorf("expected key_type=env, got %v", out["key_type"])
	}
}

func TestE2E_FileSign_SHA512(t *testing.T) {
	withTempRegistry(t)
	privPEM, _ := pemKeyPair(t)
	t.Setenv("E2E_FILE_SIGN_SHA512_KEY", privPEM)
	cs := newTestServer(t)
	path := writeTempFile(t, "hello world")

	callTool(t, cs, "key_register", map[string]any{"name": "fs-sha512-key", "type": "env", "ref": "E2E_FILE_SIGN_SHA512_KEY"})

	res := callTool(t, cs, "file_sign", map[string]any{
		"path":           path,
		"key_name":       "fs-sha512-key",
		"hash_algorithm": "sha512",
	})
	if res.IsError {
		t.Fatalf("file_sign sha512 error: %s", textOf(t, res))
	}
	out := unmarshalResult(t, res)
	if out["hash_algorithm"] != "sha512" {
		t.Errorf("expected hash_algorithm=sha512, got %v", out["hash_algorithm"])
	}
}

func TestE2E_FileSign_MissingFile(t *testing.T) {
	withTempRegistry(t)
	privPEM, _ := pemKeyPair(t)
	t.Setenv("E2E_FILE_SIGN_MISSING_KEY", privPEM)
	cs := newTestServer(t)

	callTool(t, cs, "key_register", map[string]any{"name": "fs-missing-key", "type": "env", "ref": "E2E_FILE_SIGN_MISSING_KEY"})

	res := callTool(t, cs, "file_sign", map[string]any{"path": "/nonexistent/file.txt", "key_name": "fs-missing-key"})
	if !res.IsError {
		t.Error("expected error for missing file")
	}
}

func TestE2E_FileSign_UnknownKey(t *testing.T) {
	withTempRegistry(t)
	cs := newTestServer(t)
	path := writeTempFile(t, "hello world")

	res := callTool(t, cs, "file_sign", map[string]any{"path": path, "key_name": "no-such-key"})
	if !res.IsError {
		t.Error("expected error for unknown key")
	}
}

func TestE2E_FileSign_GPGKey(t *testing.T) {
	withTempRegistry(t)
	fingerprint, _ := setupGPGE2EKey(t)
	cs := newTestServer(t)
	path := writeTempFile(t, "hello world")

	callTool(t, cs, "key_register", map[string]any{"name": "gpg-fs-key", "type": "gpg", "ref": fingerprint})

	res := callTool(t, cs, "file_sign", map[string]any{"path": path, "key_name": "gpg-fs-key"})
	if res.IsError {
		t.Fatalf("file_sign gpg error: %s", textOf(t, res))
	}
	out := unmarshalResult(t, res)
	if out["key_type"] != "gpg" {
		t.Errorf("expected key_type=gpg, got %v", out["key_type"])
	}
	sig, ok := out["signature"].(string)
	if !ok || sig == "" {
		t.Fatal("expected non-empty signature")
	}
	// Decoded bytes should start with an OpenPGP binary packet header.
	sigBytes, err := hex.DecodeString(sig)
	if err != nil {
		t.Fatalf("decode signature hex: %v", err)
	}
	if len(sigBytes) == 0 || (sigBytes[0] != 0xC2 && (sigBytes[0] < 0x88 || sigBytes[0] > 0x8B)) {
		t.Errorf("expected OpenPGP binary packet, first byte = 0x%02x", sigBytes[0])
	}
}

// --- file_verify ---

func TestE2E_FileVerify_ECDSAKey_Roundtrip(t *testing.T) {
	withTempRegistry(t)
	privPEM, pubPEM := pemKeyPair(t)
	t.Setenv("E2E_FV_KEY", privPEM)
	cs := newTestServer(t)
	path := writeTempFile(t, "content to verify")

	callTool(t, cs, "key_register", map[string]any{"name": "fv-key", "type": "env", "ref": "E2E_FV_KEY"})

	signOut := unmarshalResult(t, callTool(t, cs, "file_sign", map[string]any{"path": path, "key_name": "fv-key"}))

	res := callTool(t, cs, "file_verify", map[string]any{
		"path":           path,
		"public_key_pem": pubPEM,
		"hash":           signOut["hash"],
		"signature":      signOut["signature"],
	})
	if res.IsError {
		t.Fatalf("file_verify: %s", textOf(t, res))
	}
	out := unmarshalResult(t, res)
	if out["verified"] != true {
		t.Errorf("expected verified=true, got %v", out)
	}
	if out["hash_match"] != true {
		t.Error("expected hash_match=true")
	}
	if out["signature_valid"] != true {
		t.Error("expected signature_valid=true")
	}
}

func TestE2E_FileVerify_ECDSAKey_TamperedFile(t *testing.T) {
	withTempRegistry(t)
	privPEM, pubPEM := pemKeyPair(t)
	t.Setenv("E2E_FV_TAMPER_KEY", privPEM)
	cs := newTestServer(t)
	path := writeTempFile(t, "original content")

	callTool(t, cs, "key_register", map[string]any{"name": "fv-tamper-key", "type": "env", "ref": "E2E_FV_TAMPER_KEY"})
	signOut := unmarshalResult(t, callTool(t, cs, "file_sign", map[string]any{"path": path, "key_name": "fv-tamper-key"}))

	if err := os.WriteFile(path, []byte("tampered content"), 0o600); err != nil {
		t.Fatalf("tamper file: %v", err)
	}

	res := callTool(t, cs, "file_verify", map[string]any{
		"path":           path,
		"public_key_pem": pubPEM,
		"hash":           signOut["hash"],
		"signature":      signOut["signature"],
	})
	if res.IsError {
		t.Fatalf("file_verify: %s", textOf(t, res))
	}
	out := unmarshalResult(t, res)
	if out["hash_match"] != false {
		t.Error("expected hash_match=false for tampered file")
	}
	if out["verified"] != false {
		t.Error("expected verified=false for tampered file")
	}
}

func TestE2E_FileVerify_ECDSAKey_WrongKey(t *testing.T) {
	withTempRegistry(t)
	privPEM, _ := pemKeyPair(t)
	_, wrongPubPEM := pemKeyPair(t)
	t.Setenv("E2E_FV_WRONG_KEY", privPEM)
	cs := newTestServer(t)
	path := writeTempFile(t, "content to verify")

	callTool(t, cs, "key_register", map[string]any{"name": "fv-wrong-key", "type": "env", "ref": "E2E_FV_WRONG_KEY"})
	signOut := unmarshalResult(t, callTool(t, cs, "file_sign", map[string]any{"path": path, "key_name": "fv-wrong-key"}))

	res := callTool(t, cs, "file_verify", map[string]any{
		"path":           path,
		"public_key_pem": wrongPubPEM,
		"hash":           signOut["hash"],
		"signature":      signOut["signature"],
	})
	if res.IsError {
		t.Fatalf("file_verify: %s", textOf(t, res))
	}
	out := unmarshalResult(t, res)
	if out["hash_match"] != true {
		t.Error("expected hash_match=true (file unchanged)")
	}
	if out["signature_valid"] != false {
		t.Error("expected signature_valid=false for wrong key")
	}
	if out["verified"] != false {
		t.Error("expected verified=false for wrong key")
	}
}

func TestE2E_FileVerify_SHA512_Roundtrip(t *testing.T) {
	withTempRegistry(t)
	privPEM, pubPEM := pemKeyPair(t)
	t.Setenv("E2E_FV_SHA512_KEY", privPEM)
	cs := newTestServer(t)
	path := writeTempFile(t, "content for sha512 sign")

	callTool(t, cs, "key_register", map[string]any{"name": "fv-sha512-key", "type": "env", "ref": "E2E_FV_SHA512_KEY"})
	signOut := unmarshalResult(t, callTool(t, cs, "file_sign", map[string]any{
		"path":           path,
		"key_name":       "fv-sha512-key",
		"hash_algorithm": "sha512",
	}))

	res := callTool(t, cs, "file_verify", map[string]any{
		"path":           path,
		"public_key_pem": pubPEM,
		"hash":           signOut["hash"],
		"signature":      signOut["signature"],
		"hash_algorithm": "sha512",
	})
	if res.IsError {
		t.Fatalf("file_verify sha512: %s", textOf(t, res))
	}
	out := unmarshalResult(t, res)
	if out["verified"] != true {
		t.Errorf("expected verified=true for sha512 roundtrip, got %v", out)
	}
}

func TestE2E_FileVerify_GPGKey_Roundtrip(t *testing.T) {
	withTempRegistry(t)
	fingerprint, pgpPublicKey := setupGPGE2EKey(t)
	cs := newTestServer(t)
	path := writeTempFile(t, "content signed by gpg")

	callTool(t, cs, "key_register", map[string]any{"name": "gpg-fv-key", "type": "gpg", "ref": fingerprint})
	signOut := unmarshalResult(t, callTool(t, cs, "file_sign", map[string]any{"path": path, "key_name": "gpg-fv-key"}))

	res := callTool(t, cs, "file_verify", map[string]any{
		"path":           path,
		"public_key_pem": pgpPublicKey,
		"hash":           signOut["hash"],
		"signature":      signOut["signature"],
	})
	if res.IsError {
		t.Fatalf("file_verify gpg: %s", textOf(t, res))
	}
	out := unmarshalResult(t, res)
	if out["verified"] != true {
		t.Errorf("expected verified=true for GPG roundtrip, got %v", out)
	}
	if out["hash_match"] != true {
		t.Error("expected hash_match=true")
	}
	if out["signature_valid"] != true {
		t.Error("expected signature_valid=true")
	}
}

func TestE2E_FileVerify_GPGKey_TamperedFile(t *testing.T) {
	withTempRegistry(t)
	fingerprint, pgpPublicKey := setupGPGE2EKey(t)
	cs := newTestServer(t)
	path := writeTempFile(t, "original gpg content")

	callTool(t, cs, "key_register", map[string]any{"name": "gpg-fv-tamper-key", "type": "gpg", "ref": fingerprint})
	signOut := unmarshalResult(t, callTool(t, cs, "file_sign", map[string]any{"path": path, "key_name": "gpg-fv-tamper-key"}))

	if err := os.WriteFile(path, []byte("tampered gpg content"), 0o600); err != nil {
		t.Fatalf("tamper file: %v", err)
	}

	res := callTool(t, cs, "file_verify", map[string]any{
		"path":           path,
		"public_key_pem": pgpPublicKey,
		"hash":           signOut["hash"],
		"signature":      signOut["signature"],
	})
	if res.IsError {
		t.Fatalf("file_verify: %s", textOf(t, res))
	}
	out := unmarshalResult(t, res)
	if out["hash_match"] != false {
		t.Error("expected hash_match=false for tampered file")
	}
	if out["signature_valid"] != false {
		t.Error("expected signature_valid=false for tampered file")
	}
	if out["verified"] != false {
		t.Error("expected verified=false for tampered file")
	}
}

func TestE2E_FileVerify_GPGKey_WrongKey(t *testing.T) {
	withTempRegistry(t)
	fingerprint, _ := setupGPGE2EKey(t)
	wrongPGPPublicKey := generatePGPPublicKey(t)
	cs := newTestServer(t)
	path := writeTempFile(t, "content signed by gpg")

	callTool(t, cs, "key_register", map[string]any{"name": "gpg-fv-wrong-key", "type": "gpg", "ref": fingerprint})
	signOut := unmarshalResult(t, callTool(t, cs, "file_sign", map[string]any{"path": path, "key_name": "gpg-fv-wrong-key"}))

	res := callTool(t, cs, "file_verify", map[string]any{
		"path":           path,
		"public_key_pem": wrongPGPPublicKey,
		"hash":           signOut["hash"],
		"signature":      signOut["signature"],
	})
	if res.IsError {
		t.Fatalf("file_verify: %s", textOf(t, res))
	}
	out := unmarshalResult(t, res)
	if out["hash_match"] != true {
		t.Error("expected hash_match=true (file unchanged)")
	}
	if out["signature_valid"] != false {
		t.Error("expected signature_valid=false for wrong GPG key")
	}
	if out["verified"] != false {
		t.Error("expected verified=false for wrong GPG key")
	}
}

func TestE2E_FileVerify_InvalidPublicKey(t *testing.T) {
	withTempRegistry(t)
	cs := newTestServer(t)
	path := writeTempFile(t, "content")

	res := callTool(t, cs, "file_verify", map[string]any{
		"path":           path,
		"public_key_pem": "not a valid key or pem block",
		"hash":           "aabb",
		"signature":      "aabb",
	})
	if !res.IsError {
		t.Error("expected error for invalid public key")
	}
}

func TestE2E_FileVerify_MissingFile(t *testing.T) {
	withTempRegistry(t)
	_, pubPEM := pemKeyPair(t)
	cs := newTestServer(t)

	res := callTool(t, cs, "file_verify", map[string]any{
		"path":           "/nonexistent/file.txt",
		"public_key_pem": pubPEM,
		"hash":           "abc123",
		"signature":      "abc123",
	})
	if !res.IsError {
		t.Error("expected error for missing file")
	}
}

func TestE2E_FileVerify_InvalidSignatureHex(t *testing.T) {
	withTempRegistry(t)
	_, pubPEM := pemKeyPair(t)
	cs := newTestServer(t)
	path := writeTempFile(t, "content")

	res := callTool(t, cs, "file_verify", map[string]any{
		"path":           path,
		"public_key_pem": pubPEM,
		"hash":           "abc123",
		"signature":      "not-valid-hex!!",
	})
	if !res.IsError {
		t.Error("expected error for invalid signature hex")
	}
}

// --- key_export ---

func TestE2E_KeyExport_EnvKey(t *testing.T) {
	withTempRegistry(t)
	privPEM, _ := pemKeyPair(t)
	t.Setenv("E2E_EXPORT_ENV_KEY", privPEM)
	cs := newTestServer(t)

	callTool(t, cs, "key_register", map[string]any{"name": "export-env-key", "type": "env", "ref": "E2E_EXPORT_ENV_KEY"})

	res := callTool(t, cs, "key_export", map[string]any{"key_name": "export-env-key"})
	if res.IsError {
		t.Fatalf("key_export error: %s", textOf(t, res))
	}
	out := unmarshalResult(t, res)
	if out["format"] != "pem" {
		t.Errorf("expected format=pem, got %v", out["format"])
	}
	if out["key_type"] != "env" {
		t.Errorf("expected key_type=env, got %v", out["key_type"])
	}
	pubkey, ok := out["public_key"].(string)
	if !ok || !strings.HasPrefix(pubkey, "-----BEGIN PUBLIC KEY-----") {
		t.Errorf("expected PUBLIC KEY PEM, got: %.60v", out["public_key"])
	}
}

func TestE2E_KeyExport_GPGKey(t *testing.T) {
	withTempRegistry(t)
	fingerprint, _ := setupGPGE2EKey(t)
	cs := newTestServer(t)

	callTool(t, cs, "key_register", map[string]any{"name": "export-gpg-key", "type": "gpg", "ref": fingerprint})

	res := callTool(t, cs, "key_export", map[string]any{"key_name": "export-gpg-key"})
	if res.IsError {
		t.Fatalf("key_export error: %s", textOf(t, res))
	}
	out := unmarshalResult(t, res)
	if out["format"] != "pgp" {
		t.Errorf("expected format=pgp, got %v", out["format"])
	}
	if out["key_type"] != "gpg" {
		t.Errorf("expected key_type=gpg, got %v", out["key_type"])
	}
	pubkey, ok := out["public_key"].(string)
	if !ok || !strings.HasPrefix(pubkey, "-----BEGIN PGP PUBLIC KEY BLOCK-----") {
		t.Errorf("expected PGP public key block, got: %.60v", out["public_key"])
	}
}

func TestE2E_KeyExport_UnknownKey(t *testing.T) {
	withTempRegistry(t)
	cs := newTestServer(t)

	res := callTool(t, cs, "key_export", map[string]any{"key_name": "no-such-key"})
	if !res.IsError {
		t.Error("expected error for unknown key")
	}
}

func TestE2E_KeyExport_KeychainKey(t *testing.T) {
	withTempRegistry(t)
	cs := newTestServer(t)

	callTool(t, cs, "key_register", map[string]any{"name": "export-kc-key", "type": "keychain", "ref": "My Key"})

	res := callTool(t, cs, "key_export", map[string]any{"key_name": "export-kc-key"})
	if !res.IsError {
		t.Error("expected error for keychain key (export not supported)")
	}
}

// TestE2E_KeyExport_FileSign_FileVerify_Roundtrip_Env exercises the full
// sign-then-verify flow using key_export to supply the public key to
// file_verify, without any out-of-band key material.
func TestE2E_KeyExport_FileSign_FileVerify_Roundtrip_Env(t *testing.T) {
	withTempRegistry(t)
	privPEM, _ := pemKeyPair(t)
	t.Setenv("E2E_EXPORT_FV_KEY", privPEM)
	cs := newTestServer(t)
	path := writeTempFile(t, "content to sign and verify")

	callTool(t, cs, "key_register", map[string]any{"name": "export-fv-key", "type": "env", "ref": "E2E_EXPORT_FV_KEY"})

	signOut := unmarshalResult(t, callTool(t, cs, "file_sign", map[string]any{"path": path, "key_name": "export-fv-key"}))

	exportOut := unmarshalResult(t, callTool(t, cs, "key_export", map[string]any{"key_name": "export-fv-key"}))
	pubkey, ok := exportOut["public_key"].(string)
	if !ok || pubkey == "" {
		t.Fatalf("expected non-empty public_key from key_export, got %v", exportOut["public_key"])
	}

	res := callTool(t, cs, "file_verify", map[string]any{
		"path":           path,
		"public_key_pem": pubkey,
		"hash":           signOut["hash"],
		"signature":      signOut["signature"],
	})
	if res.IsError {
		t.Fatalf("file_verify error: %s", textOf(t, res))
	}
	out := unmarshalResult(t, res)
	if out["verified"] != true {
		t.Errorf("expected verified=true, got %v", out)
	}
}

func TestE2E_KeyExport_EmptyKeyName(t *testing.T) {
	withTempRegistry(t)
	cs := newTestServer(t)

	res := callTool(t, cs, "key_export", map[string]any{"key_name": ""})
	if !res.IsError {
		t.Error("expected error for empty key_name")
	}
}

func TestE2E_KeyExport_AfterRemove(t *testing.T) {
	withTempRegistry(t)
	privPEM, _ := pemKeyPair(t)
	t.Setenv("E2E_EXPORT_REMOVED_KEY", privPEM)
	cs := newTestServer(t)

	// Confirm export works before removal.
	callTool(t, cs, "key_register", map[string]any{"name": "removed-key", "type": "env", "ref": "E2E_EXPORT_REMOVED_KEY"})
	res := callTool(t, cs, "key_export", map[string]any{"key_name": "removed-key"})
	if res.IsError {
		t.Fatalf("expected export to succeed before removal: %s", textOf(t, res))
	}

	// Remove and confirm export now errors.
	callTool(t, cs, "key_remove", map[string]any{"name": "removed-key"})
	res = callTool(t, cs, "key_export", map[string]any{"key_name": "removed-key"})
	if !res.IsError {
		t.Error("expected error exporting a removed key")
	}
}

func TestE2E_KeyExport_MultipleKeys_CorrectOneReturned(t *testing.T) {
	withTempRegistry(t)
	privA, _ := pemKeyPair(t)
	privB, _ := pemKeyPair(t)
	t.Setenv("E2E_EXPORT_KEY_A", privA)
	t.Setenv("E2E_EXPORT_KEY_B", privB)
	cs := newTestServer(t)
	path := writeTempFile(t, "signed by key-a")

	callTool(t, cs, "key_register", map[string]any{"name": "multi-key-a", "type": "env", "ref": "E2E_EXPORT_KEY_A"})
	callTool(t, cs, "key_register", map[string]any{"name": "multi-key-b", "type": "env", "ref": "E2E_EXPORT_KEY_B"})

	signOut := unmarshalResult(t, callTool(t, cs, "file_sign", map[string]any{"path": path, "key_name": "multi-key-a"}))

	// Export key-a and verify the key-a signature — must succeed.
	exportA := unmarshalResult(t, callTool(t, cs, "key_export", map[string]any{"key_name": "multi-key-a"}))
	res := callTool(t, cs, "file_verify", map[string]any{
		"path":           path,
		"public_key_pem": exportA["public_key"],
		"hash":           signOut["hash"],
		"signature":      signOut["signature"],
	})
	if res.IsError {
		t.Fatalf("file_verify with exported key-a: %s", textOf(t, res))
	}
	if unmarshalResult(t, res)["verified"] != true {
		t.Error("expected verified=true: exported key-a should verify key-a signature")
	}

	// Export key-b and verify the same key-a signature — must fail.
	// This cross-check catches a bug where the wrong registry entry is returned,
	// regardless of Go map iteration order.
	exportB := unmarshalResult(t, callTool(t, cs, "key_export", map[string]any{"key_name": "multi-key-b"}))
	res = callTool(t, cs, "file_verify", map[string]any{
		"path":           path,
		"public_key_pem": exportB["public_key"],
		"hash":           signOut["hash"],
		"signature":      signOut["signature"],
	})
	if res.IsError {
		t.Fatalf("file_verify with exported key-b: %s", textOf(t, res))
	}
	if unmarshalResult(t, res)["verified"] != false {
		t.Error("expected verified=false: exported key-b must not verify key-a signature")
	}
}

func TestE2E_KeyExport_WrongKey_FileVerify_Fails(t *testing.T) {
	withTempRegistry(t)
	privA, _ := pemKeyPair(t)
	privB, _ := pemKeyPair(t)
	t.Setenv("E2E_EXPORT_WRONG_KEY_A", privA)
	t.Setenv("E2E_EXPORT_WRONG_KEY_B", privB)
	cs := newTestServer(t)
	path := writeTempFile(t, "signed by key-a, verified with key-b")

	callTool(t, cs, "key_register", map[string]any{"name": "wrong-sign-key", "type": "env", "ref": "E2E_EXPORT_WRONG_KEY_A"})
	callTool(t, cs, "key_register", map[string]any{"name": "wrong-export-key", "type": "env", "ref": "E2E_EXPORT_WRONG_KEY_B"})

	signOut := unmarshalResult(t, callTool(t, cs, "file_sign", map[string]any{"path": path, "key_name": "wrong-sign-key"}))

	// Export key-b and try to verify a signature made by key-a — should fail.
	exportOut := unmarshalResult(t, callTool(t, cs, "key_export", map[string]any{"key_name": "wrong-export-key"}))
	res := callTool(t, cs, "file_verify", map[string]any{
		"path":           path,
		"public_key_pem": exportOut["public_key"],
		"hash":           signOut["hash"],
		"signature":      signOut["signature"],
	})
	if res.IsError {
		t.Fatalf("file_verify: %s", textOf(t, res))
	}
	out := unmarshalResult(t, res)
	if out["hash_match"] != true {
		t.Error("expected hash_match=true (file is unmodified)")
	}
	if out["signature_valid"] != false {
		t.Error("expected signature_valid=false when verifying with wrong key")
	}
	if out["verified"] != false {
		t.Error("expected verified=false when verifying with wrong key")
	}
}

// TestE2E_KeyExport_FileSign_FileVerify_Roundtrip_GPG exercises the same
// full flow for a GPG key — the original friction point.
func TestE2E_KeyExport_FileSign_FileVerify_Roundtrip_GPG(t *testing.T) {
	withTempRegistry(t)
	fingerprint, _ := setupGPGE2EKey(t)
	cs := newTestServer(t)
	path := writeTempFile(t, "content signed by gpg")

	callTool(t, cs, "key_register", map[string]any{"name": "export-gpg-fv-key", "type": "gpg", "ref": fingerprint})

	signOut := unmarshalResult(t, callTool(t, cs, "file_sign", map[string]any{"path": path, "key_name": "export-gpg-fv-key"}))

	exportOut := unmarshalResult(t, callTool(t, cs, "key_export", map[string]any{"key_name": "export-gpg-fv-key"}))
	pubkey, ok := exportOut["public_key"].(string)
	if !ok || pubkey == "" {
		t.Fatalf("expected non-empty public_key from key_export, got %v", exportOut["public_key"])
	}

	res := callTool(t, cs, "file_verify", map[string]any{
		"path":           path,
		"public_key_pem": pubkey,
		"hash":           signOut["hash"],
		"signature":      signOut["signature"],
	})
	if res.IsError {
		t.Fatalf("file_verify error: %s", textOf(t, res))
	}
	out := unmarshalResult(t, res)
	if out["verified"] != true {
		t.Errorf("expected verified=true for GPG key_export roundtrip, got %v", out)
	}
}

// --- sidecar ---

// TestE2E_Sidecar_FileSign_CreatesSidecar verifies that file_sign with
// sidecar=true writes a <path>.sig.yaml file and returns sidecar_path in its result.
func TestE2E_Sidecar_FileSign_CreatesSidecar(t *testing.T) {
	withTempRegistry(t)
	privPEM, _ := pemKeyPair(t)
	t.Setenv("E2E_SIDECAR_CREATE_KEY", privPEM)
	cs := newTestServer(t)
	path := writeTempFile(t, "sidecar creation test")
	t.Cleanup(func() { os.Remove(path + ".sig.yaml") })

	callTool(t, cs, "key_register", map[string]any{"name": "sc-create-key", "type": "env", "ref": "E2E_SIDECAR_CREATE_KEY"})

	res := callTool(t, cs, "file_sign", map[string]any{
		"path":     path,
		"key_name": "sc-create-key",
		"sidecar":  true,
	})
	if res.IsError {
		t.Fatalf("file_sign sidecar error: %s", textOf(t, res))
	}
	out := unmarshalResult(t, res)
	if out["sidecar_path"] != path+".sig.yaml" {
		t.Errorf("expected sidecar_path=%s, got %v", path+".sig.yaml", out["sidecar_path"])
	}
	if _, err := os.Stat(path + ".sig.yaml"); err != nil {
		t.Errorf("expected .sig.yaml file to exist: %v", err)
	}
}

// TestE2E_Sidecar_Roundtrip_Env exercises the full sign-with-sidecar /
// verify-with-sidecar flow for an env key.
func TestE2E_Sidecar_Roundtrip_Env(t *testing.T) {
	withTempRegistry(t)
	privPEM, _ := pemKeyPair(t)
	t.Setenv("E2E_SIDECAR_RT_ENV_KEY", privPEM)
	cs := newTestServer(t)
	path := writeTempFile(t, "sidecar roundtrip env")
	t.Cleanup(func() { os.Remove(path + ".sig.yaml") })

	callTool(t, cs, "key_register", map[string]any{"name": "sc-rt-env-key", "type": "env", "ref": "E2E_SIDECAR_RT_ENV_KEY"})

	signRes := callTool(t, cs, "file_sign", map[string]any{
		"path":     path,
		"key_name": "sc-rt-env-key",
		"sidecar":  true,
	})
	if signRes.IsError {
		t.Fatalf("file_sign error: %s", textOf(t, signRes))
	}

	verifyRes := callTool(t, cs, "file_verify", map[string]any{
		"path":    path,
		"sidecar": true,
	})
	if verifyRes.IsError {
		t.Fatalf("file_verify sidecar error: %s", textOf(t, verifyRes))
	}
	out := unmarshalResult(t, verifyRes)
	if out["verified"] != true {
		t.Errorf("expected verified=true, got %v", out)
	}
}

// TestE2E_Sidecar_Roundtrip_GPG exercises the same flow with a GPG key.
func TestE2E_Sidecar_Roundtrip_GPG(t *testing.T) {
	withTempRegistry(t)
	fingerprint, _ := setupGPGE2EKey(t)
	cs := newTestServer(t)
	path := writeTempFile(t, "sidecar roundtrip gpg")
	t.Cleanup(func() { os.Remove(path + ".sig.yaml") })

	callTool(t, cs, "key_register", map[string]any{"name": "sc-rt-gpg-key", "type": "gpg", "ref": fingerprint})

	signRes := callTool(t, cs, "file_sign", map[string]any{
		"path":     path,
		"key_name": "sc-rt-gpg-key",
		"sidecar":  true,
	})
	if signRes.IsError {
		t.Fatalf("file_sign GPG sidecar error: %s", textOf(t, signRes))
	}

	verifyRes := callTool(t, cs, "file_verify", map[string]any{
		"path":    path,
		"sidecar": true,
	})
	if verifyRes.IsError {
		t.Fatalf("file_verify GPG sidecar error: %s", textOf(t, verifyRes))
	}
	out := unmarshalResult(t, verifyRes)
	if out["verified"] != true {
		t.Errorf("expected verified=true for GPG sidecar roundtrip, got %v", out)
	}
}

// TestE2E_Sidecar_FileVerify_MismatchedPath verifies that file_verify rejects
// a sidecar whose file field does not match the path being verified.
func TestE2E_Sidecar_FileVerify_MismatchedPath(t *testing.T) {
	withTempRegistry(t)
	privPEM, _ := pemKeyPair(t)
	t.Setenv("E2E_SIDECAR_MISMATCH_KEY", privPEM)
	cs := newTestServer(t)
	pathA := writeTempFile(t, "file A")
	pathB := writeTempFile(t, "file B")
	t.Cleanup(func() { os.Remove(pathB + ".sig.yaml") })

	callTool(t, cs, "key_register", map[string]any{"name": "sc-mismatch-key", "type": "env", "ref": "E2E_SIDECAR_MISMATCH_KEY"})

	// Sign file A with sidecar (creates pathA.sig.yaml with file=pathA).
	signRes := callTool(t, cs, "file_sign", map[string]any{
		"path":     pathA,
		"key_name": "sc-mismatch-key",
		"sidecar":  true,
	})
	if signRes.IsError {
		t.Fatalf("file_sign error: %s", textOf(t, signRes))
	}
	t.Cleanup(func() { os.Remove(pathA + ".sig.yaml") })

	// Copy pathA.sig.yaml to pathB.sig.yaml so file_verify reads it for file B.
	sidecarData, err := os.ReadFile(pathA + ".sig.yaml")
	if err != nil {
		t.Fatalf("read sidecar: %v", err)
	}
	if err := os.WriteFile(pathB+".sig.yaml", sidecarData, 0o600); err != nil {
		t.Fatalf("write sidecar copy: %v", err)
	}

	// Verify file B using its sidecar -- should fail because sidecar.file=pathA.
	verifyRes := callTool(t, cs, "file_verify", map[string]any{
		"path":    pathB,
		"sidecar": true,
	})
	if !verifyRes.IsError {
		t.Error("expected error when sidecar file field does not match path")
	}
}

// TestE2E_Sidecar_FileVerify_MissingSidecar verifies that file_verify with
// sidecar=true returns an error when no .sig.yaml file exists.
func TestE2E_Sidecar_FileVerify_MissingSidecar(t *testing.T) {
	withTempRegistry(t)
	cs := newTestServer(t)
	path := writeTempFile(t, "no sidecar here")

	res := callTool(t, cs, "file_verify", map[string]any{
		"path":    path,
		"sidecar": true,
	})
	if !res.IsError {
		t.Error("expected error when sidecar file does not exist")
	}
}

// TestE2E_Sidecar_TamperedFile verifies that a file tampered after signing
// produces verified=false when verified via its sidecar.
func TestE2E_Sidecar_TamperedFile(t *testing.T) {
	withTempRegistry(t)
	privPEM, _ := pemKeyPair(t)
	t.Setenv("E2E_SIDECAR_TAMPER_KEY", privPEM)
	cs := newTestServer(t)
	path := writeTempFile(t, "original content")
	t.Cleanup(func() { os.Remove(path + ".sig.yaml") })

	callTool(t, cs, "key_register", map[string]any{"name": "sc-tamper-key", "type": "env", "ref": "E2E_SIDECAR_TAMPER_KEY"})

	signRes := callTool(t, cs, "file_sign", map[string]any{
		"path":     path,
		"key_name": "sc-tamper-key",
		"sidecar":  true,
	})
	if signRes.IsError {
		t.Fatalf("file_sign error: %s", textOf(t, signRes))
	}

	// Tamper with the file after signing.
	if err := os.WriteFile(path, []byte("tampered content"), 0o600); err != nil {
		t.Fatalf("tamper file: %v", err)
	}

	verifyRes := callTool(t, cs, "file_verify", map[string]any{
		"path":    path,
		"sidecar": true,
	})
	if verifyRes.IsError {
		t.Fatalf("unexpected error: %s", textOf(t, verifyRes))
	}
	out := unmarshalResult(t, verifyRes)
	if out["verified"] != false {
		t.Errorf("expected verified=false for tampered file, got %v", out)
	}
	if out["hash_match"] != false {
		t.Errorf("expected hash_match=false for tampered file, got %v", out)
	}
}

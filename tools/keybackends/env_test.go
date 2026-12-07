package keybackends

import (
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/pem"
	"strings"
	"testing"
)

func pemECDSAPrivateKey(t *testing.T) string {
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

func pemRSAPrivateKey(t *testing.T) string {
	t.Helper()
	priv, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatalf("generate rsa key: %v", err)
	}
	der := x509.MarshalPKCS1PrivateKey(priv)
	return string(pem.EncodeToMemory(&pem.Block{Type: "RSA PRIVATE KEY", Bytes: der}))
}

func pemEd25519PrivateKey(t *testing.T) string {
	t.Helper()
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("generate ed25519 key: %v", err)
	}
	der, err := x509.MarshalPKCS8PrivateKey(priv)
	if err != nil {
		t.Fatalf("marshal ed25519 key: %v", err)
	}
	return string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der}))
}

func TestEnvBackend_SignVerify_ECDSA(t *testing.T) {
	t.Setenv("TEST_KEY", pemECDSAPrivateKey(t))
	b := &envAdapter{}
	data := []byte("hello world")

	sig, err := b.Sign("TEST_KEY", data)
	if err != nil {
		t.Fatalf("sign: %v", err)
	}
	ok, err := b.Verify("TEST_KEY", data, sig)
	if err != nil {
		t.Fatalf("verify: %v", err)
	}
	if !ok {
		t.Error("expected verification to succeed")
	}
}

func TestEnvBackend_SignVerify_RSA(t *testing.T) {
	t.Setenv("TEST_KEY", pemRSAPrivateKey(t))
	b := &envAdapter{}
	data := []byte("hello world")

	sig, err := b.Sign("TEST_KEY", data)
	if err != nil {
		t.Fatalf("sign: %v", err)
	}
	ok, err := b.Verify("TEST_KEY", data, sig)
	if err != nil {
		t.Fatalf("verify: %v", err)
	}
	if !ok {
		t.Error("expected verification to succeed")
	}
}

func TestEnvBackend_SignVerify_Ed25519(t *testing.T) {
	t.Setenv("TEST_KEY", pemEd25519PrivateKey(t))
	b := &envAdapter{}
	data := []byte("hello world")

	sig, err := b.Sign("TEST_KEY", data)
	if err != nil {
		t.Fatalf("sign: %v", err)
	}
	ok, err := b.Verify("TEST_KEY", data, sig)
	if err != nil {
		t.Fatalf("verify: %v", err)
	}
	if !ok {
		t.Error("expected verification to succeed")
	}
}

func TestEnvBackend_Verify_WrongData(t *testing.T) {
	t.Setenv("TEST_KEY", pemECDSAPrivateKey(t))
	b := &envAdapter{}

	sig, err := b.Sign("TEST_KEY", []byte("original"))
	if err != nil {
		t.Fatalf("sign: %v", err)
	}
	ok, err := b.Verify("TEST_KEY", []byte("tampered"), sig)
	if err != nil {
		t.Fatalf("verify: %v", err)
	}
	if ok {
		t.Error("expected verification to fail for wrong data")
	}
}

func TestEnvBackend_EncryptDecrypt_RSA(t *testing.T) {
	t.Setenv("TEST_KEY", pemRSAPrivateKey(t))
	b := &envAdapter{}
	plaintext := []byte("secret message")

	ciphertext, err := b.Encrypt("TEST_KEY", plaintext)
	if err != nil {
		t.Fatalf("encrypt: %v", err)
	}
	got, err := b.Decrypt("TEST_KEY", ciphertext)
	if err != nil {
		t.Fatalf("decrypt: %v", err)
	}
	if string(got) != string(plaintext) {
		t.Errorf("decrypt roundtrip: got %q, want %q", got, plaintext)
	}
}

func TestEnvBackend_Sign_EnvNotSet(t *testing.T) {
	b := &envAdapter{}
	_, err := b.Sign("NONEXISTENT_VAR_XYZ", []byte("data"))
	if err == nil {
		t.Error("expected error for unset env var")
	}
}

func TestEnvBackend_Sign_BadPEM(t *testing.T) {
	t.Setenv("TEST_KEY", "this is not pem")
	b := &envAdapter{}
	_, err := b.Sign("TEST_KEY", []byte("data"))
	if err == nil {
		t.Error("expected error for invalid PEM")
	}
}

func pemECDSAPublicKey(t *testing.T) (privPEM, pubPEM string) {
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

func TestVerifyWithPEM_ECDSA_Roundtrip(t *testing.T) {
	privPEM, pubPEM := pemECDSAPublicKey(t)
	t.Setenv("TEST_VPK_ECDSA", privPEM)
	b := &envAdapter{}
	data := []byte("hello world")

	sig, err := b.Sign("TEST_VPK_ECDSA", data)
	if err != nil {
		t.Fatalf("sign: %v", err)
	}
	ok, err := VerifyWithPEM(pubPEM, data, sig)
	if err != nil {
		t.Fatalf("VerifyWithPEM: %v", err)
	}
	if !ok {
		t.Error("expected verification to succeed")
	}
}

func TestVerifyWithPEM_ECDSA_WrongData(t *testing.T) {
	privPEM, pubPEM := pemECDSAPublicKey(t)
	t.Setenv("TEST_VPK_ECDSA_WRONG", privPEM)
	b := &envAdapter{}

	sig, err := b.Sign("TEST_VPK_ECDSA_WRONG", []byte("original"))
	if err != nil {
		t.Fatalf("sign: %v", err)
	}
	ok, err := VerifyWithPEM(pubPEM, []byte("tampered"), sig)
	if err != nil {
		t.Fatalf("VerifyWithPEM: %v", err)
	}
	if ok {
		t.Error("expected verification to fail for wrong data")
	}
}

func TestVerifyWithPEM_InvalidPEM(t *testing.T) {
	_, err := VerifyWithPEM("not a pem block", []byte("data"), []byte("sig"))
	if err == nil {
		t.Error("expected error for invalid PEM")
	}
}

func TestVerifyWithPEM_UnsupportedPEMType(t *testing.T) {
	block := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: []byte("junk")})
	_, err := VerifyWithPEM(string(block), []byte("data"), []byte("sig"))
	if err == nil {
		t.Error("expected error for unsupported PEM type")
	}
}

// --- ExportPublicKey ---

func TestEnvAdapter_ExportPublicKey_ECDSA(t *testing.T) {
	t.Setenv("TEST_KEY", pemECDSAPrivateKey(t))
	b := &envAdapter{}

	pubkey, format, err := b.ExportPublicKey("TEST_KEY")
	if err != nil {
		t.Fatalf("ExportPublicKey: %v", err)
	}
	if format != "pem" {
		t.Errorf("expected format=pem, got %q", format)
	}
	if !strings.HasPrefix(pubkey, "-----BEGIN PUBLIC KEY-----") {
		t.Errorf("expected PUBLIC KEY PEM, got: %.60s", pubkey)
	}
}

func TestEnvAdapter_ExportPublicKey_RSA(t *testing.T) {
	t.Setenv("TEST_KEY", pemRSAPrivateKey(t))
	b := &envAdapter{}

	pubkey, format, err := b.ExportPublicKey("TEST_KEY")
	if err != nil {
		t.Fatalf("ExportPublicKey: %v", err)
	}
	if format != "pem" {
		t.Errorf("expected format=pem, got %q", format)
	}
	if !strings.HasPrefix(pubkey, "-----BEGIN PUBLIC KEY-----") {
		t.Errorf("expected PUBLIC KEY PEM, got: %.60s", pubkey)
	}
}

func TestEnvAdapter_ExportPublicKey_Ed25519(t *testing.T) {
	t.Setenv("TEST_KEY", pemEd25519PrivateKey(t))
	b := &envAdapter{}

	pubkey, format, err := b.ExportPublicKey("TEST_KEY")
	if err != nil {
		t.Fatalf("ExportPublicKey: %v", err)
	}
	if format != "pem" {
		t.Errorf("expected format=pem, got %q", format)
	}
	if !strings.HasPrefix(pubkey, "-----BEGIN PUBLIC KEY-----") {
		t.Errorf("expected PUBLIC KEY PEM, got: %.60s", pubkey)
	}
}

func TestEnvAdapter_ExportPublicKey_EnvNotSet(t *testing.T) {
	b := &envAdapter{}
	_, _, err := b.ExportPublicKey("NONEXISTENT_VAR_XYZ")
	if err == nil {
		t.Error("expected error for unset env var")
	}
}

func TestEnvAdapter_ExportPublicKey_Roundtrip(t *testing.T) {
	privPEM, _ := pemECDSAPublicKey(t)
	t.Setenv("TEST_KEY", privPEM)
	b := &envAdapter{}

	data := []byte("hello world")
	sig, err := b.Sign("TEST_KEY", data)
	if err != nil {
		t.Fatalf("sign: %v", err)
	}

	pubkey, _, err := b.ExportPublicKey("TEST_KEY")
	if err != nil {
		t.Fatalf("ExportPublicKey: %v", err)
	}

	ok, err := VerifyWithPEM(pubkey, data, sig)
	if err != nil {
		t.Fatalf("VerifyWithPEM: %v", err)
	}
	if !ok {
		t.Error("expected verification to succeed using exported public key")
	}
}

func TestEnvBackend_Encrypt_UnsupportedKeyType(t *testing.T) {
	t.Setenv("TEST_KEY", pemECDSAPrivateKey(t))
	b := &envAdapter{}
	_, err := b.Encrypt("TEST_KEY", []byte("data"))
	if err == nil {
		t.Error("expected error when encrypting with ECDSA key")
	}
}

// --- KeyAlgorithm ---

func pemECDSAPrivateKeyP384(t *testing.T) string {
	t.Helper()
	priv, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	if err != nil {
		t.Fatalf("generate ecdsa p384 key: %v", err)
	}
	der, err := x509.MarshalECPrivateKey(priv)
	if err != nil {
		t.Fatalf("marshal ecdsa p384 key: %v", err)
	}
	return string(pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: der}))
}

func pemECDSAPrivateKeyP521(t *testing.T) string {
	t.Helper()
	priv, err := ecdsa.GenerateKey(elliptic.P521(), rand.Reader)
	if err != nil {
		t.Fatalf("generate ecdsa p521 key: %v", err)
	}
	der, err := x509.MarshalECPrivateKey(priv)
	if err != nil {
		t.Fatalf("marshal ecdsa p521 key: %v", err)
	}
	return string(pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: der}))
}

func TestEnvAdapter_KeyAlgorithm_P256(t *testing.T) {
	t.Setenv("TEST_ALGO_P256", pemECDSAPrivateKey(t))
	b := &envAdapter{}
	alg := b.KeyAlgorithm("TEST_ALGO_P256")
	if alg != "P-256" {
		t.Errorf("expected P-256, got %q", alg)
	}
}

func TestEnvAdapter_KeyAlgorithm_P384(t *testing.T) {
	t.Setenv("TEST_ALGO_P384", pemECDSAPrivateKeyP384(t))
	b := &envAdapter{}
	alg := b.KeyAlgorithm("TEST_ALGO_P384")
	if alg != "P-384" {
		t.Errorf("expected P-384, got %q", alg)
	}
}

func TestEnvAdapter_KeyAlgorithm_P521(t *testing.T) {
	t.Setenv("TEST_ALGO_P521", pemECDSAPrivateKeyP521(t))
	b := &envAdapter{}
	alg := b.KeyAlgorithm("TEST_ALGO_P521")
	if alg != "P-521" {
		t.Errorf("expected P-521, got %q", alg)
	}
}

func TestEnvAdapter_KeyAlgorithm_Ed25519(t *testing.T) {
	t.Setenv("TEST_ALGO_ED25519", pemEd25519PrivateKey(t))
	b := &envAdapter{}
	alg := b.KeyAlgorithm("TEST_ALGO_ED25519")
	if alg != "Ed25519" {
		t.Errorf("expected Ed25519, got %q", alg)
	}
}

func TestEnvAdapter_KeyAlgorithm_RSA_ReturnsEmpty(t *testing.T) {
	// RSA is unaffected -- KeyAlgorithm should return "" so no warning is emitted.
	t.Setenv("TEST_ALGO_RSA", pemRSAPrivateKey(t))
	b := &envAdapter{}
	alg := b.KeyAlgorithm("TEST_ALGO_RSA")
	if alg != "" {
		t.Errorf("RSA should return empty algorithm string, got %q", alg)
	}
}

func TestEnvAdapter_KeyAlgorithm_EnvNotSet_ReturnsEmpty(t *testing.T) {
	b := &envAdapter{}
	alg := b.KeyAlgorithm("NONEXISTENT_ENV_VAR_FOR_ALGO_XYZ")
	if alg != "" {
		t.Errorf("unset env var should return empty algorithm, got %q", alg)
	}
}

func TestEnvAdapter_KeyAlgorithm_P256_ProducesAdvisoryWarning(t *testing.T) {
	// End-to-end: P-256 key → KeyAlgorithm → AdvisoryWarningForAlgorithm → non-empty warning.
	t.Setenv("TEST_ALGO_WARN_P256", pemECDSAPrivateKey(t))
	b := &envAdapter{}
	alg := b.KeyAlgorithm("TEST_ALGO_WARN_P256")
	warn := AdvisoryWarningForAlgorithm(alg)
	if warn == "" {
		t.Errorf("P-256 key should produce advisory warning, got empty (alg=%q)", alg)
	}
}

func TestEnvAdapter_KeyAlgorithm_RSA_ProducesNoAdvisoryWarning(t *testing.T) {
	t.Setenv("TEST_ALGO_WARN_RSA", pemRSAPrivateKey(t))
	b := &envAdapter{}
	alg := b.KeyAlgorithm("TEST_ALGO_WARN_RSA")
	warn := AdvisoryWarningForAlgorithm(alg)
	if warn != "" {
		t.Errorf("RSA key should produce no advisory warning, got %q", warn)
	}
}

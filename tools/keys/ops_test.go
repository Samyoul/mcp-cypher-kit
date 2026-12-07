package keys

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

// mustRegisterEnvKey registers an env-type key in the temp registry and sets the
// env var to the provided PEM string.
func mustRegisterEnvKey(t *testing.T, name, envVar, pemStr string) {
	t.Helper()
	t.Setenv(envVar, pemStr)
	mustRegister(t, name, "env", envVar, "")
}

func TestKeySign_Valid(t *testing.T) {
	withTempRegistry(t)
	mustRegisterEnvKey(t, "my-key", "MY_ECDSA_KEY", pemECDSAPrivateKey(t))

	sig, keyType, _, err := Sign("my-key", []byte("hello"))
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if len(sig) == 0 {
		t.Error("expected non-empty signature")
	}
	if keyType != "env" {
		t.Errorf("expected key_type=env, got %q", keyType)
	}
}

func TestKeySign_Verify_Roundtrip(t *testing.T) {
	withTempRegistry(t)
	mustRegisterEnvKey(t, "my-key", "MY_ED25519_KEY", pemEd25519PrivateKey(t))

	data := []byte("hello world")

	sig, _, _, err := Sign("my-key", data)
	if err != nil {
		t.Fatalf("sign unexpected error: %v", err)
	}

	ok, keyType, err := Verify("my-key", data, sig)
	if err != nil {
		t.Fatalf("verify unexpected error: %v", err)
	}
	if !ok {
		t.Error("expected verified=true")
	}
	if keyType != "env" {
		t.Errorf("expected key_type=env, got %q", keyType)
	}
}

func TestKeyEncrypt_Decrypt_Roundtrip(t *testing.T) {
	withTempRegistry(t)
	mustRegisterEnvKey(t, "my-rsa-key", "MY_RSA_KEY", pemRSAPrivateKey(t))

	plaintext := []byte("secret message")

	ciphertext, _, err := Encrypt("my-rsa-key", plaintext)
	if err != nil {
		t.Fatalf("encrypt unexpected error: %v", err)
	}

	decrypted, keyType, err := Decrypt("my-rsa-key", ciphertext)
	if err != nil {
		t.Fatalf("decrypt unexpected error: %v", err)
	}
	if string(decrypted) != string(plaintext) {
		t.Errorf("expected plaintext=%q, got %q", plaintext, decrypted)
	}
	if keyType != "env" {
		t.Errorf("expected key_type=env, got %q", keyType)
	}
}

func TestKeySign_KeyNotFound(t *testing.T) {
	withTempRegistry(t)

	_, _, _, err := Sign("nonexistent", []byte("data"))
	if err == nil {
		t.Error("expected error for missing key")
	}
}

// --- ExportPublicKey ---

func TestExportPublicKey_Valid_Env(t *testing.T) {
	withTempRegistry(t)
	mustRegisterEnvKey(t, "my-key", "MY_ECDSA_KEY", pemECDSAPrivateKey(t))

	pubkey, format, keyType, err := ExportPublicKey("my-key")
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if format != "pem" {
		t.Errorf("expected format=pem, got %q", format)
	}
	if keyType != "env" {
		t.Errorf("expected key_type=env, got %q", keyType)
	}
	if !strings.HasPrefix(pubkey, "-----BEGIN PUBLIC KEY-----") {
		t.Errorf("expected PUBLIC KEY PEM, got: %.60s", pubkey)
	}
}

func TestExportPublicKey_KeyNotFound(t *testing.T) {
	withTempRegistry(t)

	_, _, _, err := ExportPublicKey("nonexistent")
	if err == nil {
		t.Error("expected error for missing key")
	}
}

func TestExportPublicKey_UnsupportedType_Keychain(t *testing.T) {
	withTempRegistry(t)
	mustRegister(t, "kc-key", "keychain", "My Key", "")

	_, _, _, err := ExportPublicKey("kc-key")
	if err == nil {
		t.Error("expected error for keychain key (export not supported)")
	}
}

func TestKeyEncrypt_UnsupportedBySSHAgent(t *testing.T) {
	withTempRegistry(t)
	mustRegister(t, "agent-key", "ssh-agent", "my-key", "")

	_, _, err := Encrypt("agent-key", []byte("data"))
	if err == nil {
		t.Error("expected error for unsupported operation")
	}
}

package keybackends

import (
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"encoding/pem"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"golang.org/x/crypto/ssh/agent"
)

func newInMemoryAgentBackend(kr agent.Agent) *sshAgentAdapter {
	return &sshAgentAdapter{
		dial: func() (agent.Agent, func(), error) {
			return kr, func() {}, nil
		},
	}
}

func TestSSHAgentBackend_SignVerify_Ed25519(t *testing.T) {
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("generate key: %v", err)
	}
	kr := agent.NewKeyring()
	if err := kr.Add(agent.AddedKey{PrivateKey: priv, Comment: "test-ed25519"}); err != nil {
		t.Fatalf("add key: %v", err)
	}

	b := newInMemoryAgentBackend(kr)
	data := []byte("hello from ssh agent")

	sig, err := b.Sign("test-ed25519", data)
	if err != nil {
		t.Fatalf("sign: %v", err)
	}
	ok, err := b.Verify("test-ed25519", data, sig)
	if err != nil {
		t.Fatalf("verify: %v", err)
	}
	if !ok {
		t.Error("expected verification to succeed")
	}
}

func TestSSHAgentBackend_SignVerify_ECDSA(t *testing.T) {
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("generate key: %v", err)
	}
	kr := agent.NewKeyring()
	if err := kr.Add(agent.AddedKey{PrivateKey: priv, Comment: "test-ecdsa"}); err != nil {
		t.Fatalf("add key: %v", err)
	}

	b := newInMemoryAgentBackend(kr)
	data := []byte("hello from ssh agent")

	sig, err := b.Sign("test-ecdsa", data)
	if err != nil {
		t.Fatalf("sign: %v", err)
	}
	ok, err := b.Verify("test-ecdsa", data, sig)
	if err != nil {
		t.Fatalf("verify: %v", err)
	}
	if !ok {
		t.Error("expected verification to succeed")
	}
}

func TestSSHAgentBackend_Verify_WrongData(t *testing.T) {
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("generate key: %v", err)
	}
	kr := agent.NewKeyring()
	if err := kr.Add(agent.AddedKey{PrivateKey: priv, Comment: "my-key"}); err != nil {
		t.Fatalf("add key: %v", err)
	}

	b := newInMemoryAgentBackend(kr)
	sig, err := b.Sign("my-key", []byte("original"))
	if err != nil {
		t.Fatalf("sign: %v", err)
	}
	ok, err := b.Verify("my-key", []byte("tampered"), sig)
	if err != nil {
		t.Fatalf("verify: %v", err)
	}
	if ok {
		t.Error("expected verification to fail for wrong data")
	}
}

func TestSSHAgentBackend_FindKey_NotFound(t *testing.T) {
	b := newInMemoryAgentBackend(agent.NewKeyring())
	_, err := b.Sign("nonexistent", []byte("data"))
	if err == nil {
		t.Error("expected error when key not found in agent")
	}
}

func TestSSHAgentBackend_Encrypt_NotSupported(t *testing.T) {
	b := newInMemoryAgentBackend(agent.NewKeyring())
	_, err := b.Encrypt("any", []byte("data"))
	if err != errOpNotSupported {
		t.Errorf("expected errOpNotSupported, got %v", err)
	}
}

func TestSSHAgentBackend_Decrypt_NotSupported(t *testing.T) {
	b := newInMemoryAgentBackend(agent.NewKeyring())
	_, err := b.Decrypt("any", []byte("data"))
	if err != errOpNotSupported {
		t.Errorf("expected errOpNotSupported, got %v", err)
	}
}

func TestSSHAgentAdapter_NewAdapter_SockNotSet(t *testing.T) {
	t.Setenv("SSH_AUTH_SOCK", "")
	_, err := newSSHAgentAdapter()
	if err == nil {
		t.Error("expected error when SSH_AUTH_SOCK is not set")
	}
}

func TestSSHAgentAdapter_Discover(t *testing.T) {
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("generate key: %v", err)
	}
	kr := agent.NewKeyring()
	if err := kr.Add(agent.AddedKey{PrivateKey: priv, Comment: "discover-key"}); err != nil {
		t.Fatalf("add key: %v", err)
	}

	b := newInMemoryAgentBackend(kr)
	keys, err := b.Discover()
	if err != nil {
		t.Fatalf("discover: %v", err)
	}
	if len(keys) != 1 {
		t.Fatalf("expected 1 key, got %d", len(keys))
	}
	if keys[0].Ref != "discover-key" {
		t.Errorf("expected ref discover-key, got %q", keys[0].Ref)
	}
	if keys[0].Type != "ssh-agent" {
		t.Errorf("expected type ssh-agent, got %q", keys[0].Type)
	}
	if keys[0].Algorithm != "ssh-ed25519" {
		t.Errorf("expected algorithm=ssh-ed25519, got %q", keys[0].Algorithm)
	}
}

func TestSSHAgentAdapter_Discover_AlgorithmField(t *testing.T) {
	_, ed25519Priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("generate ed25519 key: %v", err)
	}
	ecdsaPriv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("generate ecdsa key: %v", err)
	}
	kr := agent.NewKeyring()
	if err := kr.Add(agent.AddedKey{PrivateKey: ed25519Priv, Comment: "my-ed25519"}); err != nil {
		t.Fatalf("add ed25519 key: %v", err)
	}
	if err := kr.Add(agent.AddedKey{PrivateKey: ecdsaPriv, Comment: "my-ecdsa"}); err != nil {
		t.Fatalf("add ecdsa key: %v", err)
	}

	b := newInMemoryAgentBackend(kr)
	keys, err := b.Discover()
	if err != nil {
		t.Fatalf("discover: %v", err)
	}
	if len(keys) != 2 {
		t.Fatalf("expected 2 keys, got %d", len(keys))
	}

	algoByRef := map[string]string{}
	for _, k := range keys {
		algoByRef[k.Ref] = k.Algorithm
	}
	if algoByRef["my-ed25519"] != "ssh-ed25519" {
		t.Errorf("expected algorithm=ssh-ed25519, got %q", algoByRef["my-ed25519"])
	}
	if algoByRef["my-ecdsa"] != "ecdsa-sha2-nistp256" {
		t.Errorf("expected algorithm=ecdsa-sha2-nistp256, got %q", algoByRef["my-ecdsa"])
	}
}

func TestSSHConfigIdentityFiles_Deduplication(t *testing.T) {
	dir := t.TempDir()
	config := filepath.Join(dir, "config")
	if err := os.WriteFile(config, []byte(`
Host example.com
  IdentityFile ~/.ssh/id_ed25519
  IdentityFile ~/.ssh/id_rsa

Host other
  IdentityFile ~/.ssh/id_ed25519
`), 0o600); err != nil {
		t.Fatalf("write SSH config: %v", err)
	}

	files := sshConfigIdentityFiles(config)
	if len(files) != 2 {
		t.Fatalf("expected 2 unique identity files, got %d: %v", len(files), files)
	}
}

func TestSSHConfigIdentityFiles_Missing(t *testing.T) {
	files := sshConfigIdentityFiles("/nonexistent/path/config")
	if len(files) != 0 {
		t.Errorf("expected no files for missing config, got %v", files)
	}
}

func TestSSHAgentAdapter_Annotate_NoIdentityFiles(t *testing.T) {
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("generate key: %v", err)
	}
	kr := agent.NewKeyring()
	if err := kr.Add(agent.AddedKey{PrivateKey: priv, Comment: "my-key"}); err != nil {
		t.Fatalf("add key: %v", err)
	}
	b := newInMemoryAgentBackend(kr)
	keys, err := b.Discover()
	if err != nil {
		t.Fatalf("discover: %v", err)
	}

	// Point to a non-existent config so no identity files are found.
	dir := t.TempDir()
	t.Setenv("HOME", dir) // no .ssh/config exists
	b.Annotate(keys)

	if keys[0].SSH != nil {
		t.Errorf("expected no ssh annotations, got %+v", keys[0].SSH)
	}
}

func TestSSHAgentAdapter_Discover_FallbackToFingerprint(t *testing.T) {
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("generate key: %v", err)
	}
	kr := agent.NewKeyring()
	if err := kr.Add(agent.AddedKey{PrivateKey: priv, Comment: ""}); err != nil {
		t.Fatalf("add key: %v", err)
	}

	b := newInMemoryAgentBackend(kr)
	keys, err := b.Discover()
	if err != nil {
		t.Fatalf("discover: %v", err)
	}
	if len(keys) != 1 {
		t.Fatalf("expected 1 key, got %d", len(keys))
	}
	if len(keys[0].Ref) < 7 || keys[0].Ref[:7] != "SHA256:" {
		t.Errorf("expected SHA256 fingerprint ref, got %q", keys[0].Ref)
	}
}

// --- ExportPublicKey ---

func TestSSHAgentAdapter_ExportPublicKey_Ed25519(t *testing.T) {
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("generate key: %v", err)
	}
	kr := agent.NewKeyring()
	if err := kr.Add(agent.AddedKey{PrivateKey: priv, Comment: "my-ed25519"}); err != nil {
		t.Fatalf("add key: %v", err)
	}

	b := newInMemoryAgentBackend(kr)
	pubkey, format, err := b.ExportPublicKey("my-ed25519")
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

func TestSSHAgentAdapter_ExportPublicKey_ECDSA(t *testing.T) {
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("generate key: %v", err)
	}
	kr := agent.NewKeyring()
	if err := kr.Add(agent.AddedKey{PrivateKey: priv, Comment: "my-ecdsa"}); err != nil {
		t.Fatalf("add key: %v", err)
	}

	b := newInMemoryAgentBackend(kr)
	pubkey, format, err := b.ExportPublicKey("my-ecdsa")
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

func TestSSHAgentAdapter_ExportPublicKey_NotFound(t *testing.T) {
	b := newInMemoryAgentBackend(agent.NewKeyring())
	_, _, err := b.ExportPublicKey("nonexistent")
	if err == nil {
		t.Error("expected error when key not found in agent")
	}
}

func TestSSHAgentAdapter_ExportPublicKey_Roundtrip_Ed25519(t *testing.T) {
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("generate key: %v", err)
	}
	kr := agent.NewKeyring()
	if err := kr.Add(agent.AddedKey{PrivateKey: priv, Comment: "my-ed25519"}); err != nil {
		t.Fatalf("add key: %v", err)
	}

	b := newInMemoryAgentBackend(kr)
	exportedPEM, _, err := b.ExportPublicKey("my-ed25519")
	if err != nil {
		t.Fatalf("ExportPublicKey: %v", err)
	}

	// Confirm the exported key matches the original.
	block, _ := pem.Decode([]byte(exportedPEM))
	if block == nil {
		t.Fatal("expected valid PEM block")
	}
	parsedPub, err := x509.ParsePKIXPublicKey(block.Bytes)
	if err != nil {
		t.Fatalf("ParsePKIXPublicKey: %v", err)
	}
	ed25519Pub, ok := parsedPub.(ed25519.PublicKey)
	if !ok {
		t.Fatalf("expected ed25519.PublicKey, got %T", parsedPub)
	}
	if !ed25519Pub.Equal(pub) {
		t.Error("exported public key does not match original")
	}

	// Verify a direct signature using VerifyWithPEM.
	data := []byte("hello world")
	sig := ed25519.Sign(priv, data)
	verified, err := VerifyWithPEM(exportedPEM, data, sig)
	if err != nil {
		t.Fatalf("VerifyWithPEM: %v", err)
	}
	if !verified {
		t.Error("expected verification to succeed using exported public key")
	}
}

package keyadapters

import (
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"os"
	"path/filepath"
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
}

func TestSSHConfigIdentityFiles_Deduplication(t *testing.T) {
	dir := t.TempDir()
	config := filepath.Join(dir, "config")
	os.WriteFile(config, []byte(`
Host example.com
  IdentityFile ~/.ssh/id_ed25519
  IdentityFile ~/.ssh/id_rsa

Host other
  IdentityFile ~/.ssh/id_ed25519
`), 0o600)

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

	if keys[0].SSHIdentityFiles != nil {
		t.Errorf("expected no ssh identity files, got %v", keys[0].SSHIdentityFiles)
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

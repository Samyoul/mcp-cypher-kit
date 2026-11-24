package keyadapters

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

func skipIfNoGPG(t *testing.T) {
	t.Helper()
	if _, err := exec.LookPath("gpg"); err != nil {
		t.Skip("gpg not in PATH")
	}
}

// setupGPGTestKey creates a temporary GNUPGHOME, generates a test key, and
// returns the key fingerprint. Sets GNUPGHOME for the duration of the test.
func setupGPGTestKey(t *testing.T) string {
	t.Helper()
	skipIfNoGPG(t)

	// Use /tmp directly to keep the socket path short (macOS limit ~104 chars).
	gnupgHome, err := os.MkdirTemp("/tmp", "gpgtest")
	if err != nil {
		t.Fatalf("MkdirTemp: %v", err)
	}
	if err := os.Chmod(gnupgHome, 0o700); err != nil {
		t.Fatalf("chmod gnupghome: %v", err)
	}
	t.Cleanup(func() { os.RemoveAll(gnupgHome) })
	t.Setenv("GNUPGHOME", gnupgHome)

	batchFile := filepath.Join(gnupgHome, "keygen.batch")
	batch := `%no-protection
Key-Type: RSA
Key-Length: 2048
Subkey-Type: RSA
Subkey-Length: 2048
Name-Real: Test Key
Name-Email: test@example.com
Expire-Date: 0
%commit
`
	if err = os.WriteFile(batchFile, []byte(batch), 0o600); err != nil {
		t.Fatalf("write batch file: %v", err)
	}

	cmd := exec.Command("gpg", "--batch", "--gen-key", batchFile)
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("gpg gen-key: %v: %s", err, out)
	}

	cmd = exec.Command("gpg", "--list-keys", "--with-colons")
	out, err := cmd.Output()
	if err != nil {
		t.Fatalf("gpg list-keys: %v", err)
	}
	for _, line := range strings.Split(string(out), "\n") {
		if strings.HasPrefix(line, "fpr:") {
			parts := strings.Split(line, ":")
			if len(parts) >= 10 && parts[9] != "" {
				return parts[9]
			}
		}
	}
	t.Fatal("could not find fingerprint in gpg output")
	return ""
}

func TestGPGAdapter_SignVerify_Roundtrip(t *testing.T) {
	fingerprint := setupGPGTestKey(t)
	a := &gpgAdapter{}
	data := []byte("hello world")

	sig, err := a.Sign(fingerprint, data)
	if err != nil {
		t.Fatalf("sign: %v", err)
	}
	ok, err := a.Verify(fingerprint, data, sig)
	if err != nil {
		t.Fatalf("verify: %v", err)
	}
	if !ok {
		t.Error("expected verification to succeed")
	}
}

func TestGPGAdapter_Verify_WrongData(t *testing.T) {
	fingerprint := setupGPGTestKey(t)
	a := &gpgAdapter{}

	sig, err := a.Sign(fingerprint, []byte("original"))
	if err != nil {
		t.Fatalf("sign: %v", err)
	}
	ok, err := a.Verify(fingerprint, []byte("tampered"), sig)
	if err != nil {
		t.Fatalf("verify: %v", err)
	}
	if ok {
		t.Error("expected verification to fail for wrong data")
	}
}

func TestGPGAdapter_EncryptDecrypt_Roundtrip(t *testing.T) {
	fingerprint := setupGPGTestKey(t)
	a := &gpgAdapter{}
	plaintext := []byte("secret message")

	ciphertext, err := a.Encrypt(fingerprint, plaintext)
	if err != nil {
		t.Fatalf("encrypt: %v", err)
	}
	got, err := a.Decrypt(fingerprint, ciphertext)
	if err != nil {
		t.Fatalf("decrypt: %v", err)
	}
	if string(got) != string(plaintext) {
		t.Errorf("decrypt roundtrip: got %q, want %q", got, plaintext)
	}
}

func TestGPGAdapter_NewAdapter_GPGNotFound(t *testing.T) {
	t.Setenv("PATH", "")
	_, err := newGPGAdapter()
	if err == nil {
		t.Error("expected error when gpg not in PATH")
	}
}

func TestGPGAdapter_Annotate_GitSigningKey(t *testing.T) {
	// Write a ~/.gitconfig in a temp HOME with a known short key ID.
	home := t.TempDir()
	if err := os.WriteFile(filepath.Join(home, ".gitconfig"), []byte("[user]\n\tsigningkey = DEADBEEF\n"), 0o600); err != nil {
		t.Fatalf("write gitconfig: %v", err)
	}
	t.Setenv("HOME", home)

	keys := []DiscoveredKey{
		{Type: "gpg", Ref: "AABBCCDDEEFF00001111222233334444DEADBEEF"},
		{Type: "gpg", Ref: "DEADBEEF00001111FFFFFFFFFFFFFFFFFFFFFFFF"},
	}
	a := &gpgAdapter{}
	a.Annotate(keys)

	if keys[0].GPG == nil || !keys[0].GPG.SigningKey {
		t.Error("expected first key (ref ends with DEADBEEF) to be marked as git signing key")
	}
	if keys[1].GPG != nil && keys[1].GPG.SigningKey {
		t.Error("expected second key not to be marked as git signing key")
	}
}

func TestGPGAdapter_Annotate_GPGDefaultKey(t *testing.T) {
	gnupgHome := t.TempDir()
	if err := os.WriteFile(filepath.Join(gnupgHome, "gpg.conf"), []byte("default-key DEADBEEF\n"), 0o600); err != nil {
		t.Fatalf("write gpg.conf: %v", err)
	}
	t.Setenv("GNUPGHOME", gnupgHome)

	keys := []DiscoveredKey{
		{Type: "gpg", Ref: "AABBCCDDEEFF00001111222233334444DEADBEEF"},
		{Type: "gpg", Ref: "DEADBEEF00001111FFFFFFFFFFFFFFFFFFFFFFFF"},
	}
	a := &gpgAdapter{}
	a.Annotate(keys)

	if keys[0].GPG == nil || !keys[0].GPG.DefaultKey {
		t.Error("expected first key (ref ends with DEADBEEF) to be marked as gpg default key")
	}
	if keys[1].GPG != nil && keys[1].GPG.DefaultKey {
		t.Error("expected second key not to be marked as gpg default key")
	}
}

func TestGPGAdapter_Annotate_GPGDefaultKey_NotSet(t *testing.T) {
	gnupgHome := t.TempDir()
	if err := os.WriteFile(filepath.Join(gnupgHome, "gpg.conf"), []byte("# no default-key set\n"), 0o600); err != nil {
		t.Fatalf("write gpg.conf: %v", err)
	}
	t.Setenv("GNUPGHOME", gnupgHome)

	keys := []DiscoveredKey{
		{Type: "gpg", Ref: "AABBCCDDEEFF00001111222233334444DEADBEEF"},
	}
	a := &gpgAdapter{}
	a.Annotate(keys)

	if keys[0].GPG != nil && keys[0].GPG.DefaultKey {
		t.Error("expected no gpg_default_key annotation when default-key is not set")
	}
}

func TestGPGAdapter_Discover(t *testing.T) {
	setupGPGTestKey(t)
	a := &gpgAdapter{}

	keys, err := a.Discover()
	if err != nil {
		t.Fatalf("discover: %v", err)
	}
	if len(keys) == 0 {
		t.Fatal("expected at least one discovered key")
	}
	for _, k := range keys {
		if k.Type != "gpg" {
			t.Errorf("expected type gpg, got %q", k.Type)
		}
		if k.Ref == "" {
			t.Error("expected non-empty Ref (fingerprint)")
		}
	}
}

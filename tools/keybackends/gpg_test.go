package keybackends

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

func skipIfNoGPGConnectAgent(t *testing.T) {
	t.Helper()
	if _, err := exec.LookPath("gpg-connect-agent"); err != nil {
		t.Skip("gpg-connect-agent not in PATH")
	}
}

// setupProtectedGPGTestKey creates a temporary GNUPGHOME with a
// passphrase-protected key and returns its fingerprint.
func setupProtectedGPGTestKey(t *testing.T, passphrase string) string {
	t.Helper()
	skipIfNoGPG(t)

	gnupgHome, err := os.MkdirTemp("/tmp", "gpgtest-protected")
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
	batch := "Key-Type: RSA\nKey-Length: 2048\nSubkey-Type: RSA\nSubkey-Length: 2048\nName-Real: Protected Key\nName-Email: protected@example.com\nExpire-Date: 0\nPassphrase: " + passphrase + "\n%commit\n"
	if err := os.WriteFile(batchFile, []byte(batch), 0o600); err != nil {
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

func TestVerifyWithOpenPGP_Roundtrip(t *testing.T) {
	fingerprint := setupGPGTestKey(t)
	a := &gpgAdapter{}
	data := []byte("hello world")

	sig, err := a.Sign(fingerprint, data)
	if err != nil {
		t.Fatalf("sign: %v", err)
	}

	// Export the public key as a PGP public key block.
	pubKey, err := exec.Command("gpg", "--export", "--armor", fingerprint).Output()
	if err != nil {
		t.Fatalf("gpg export: %v", err)
	}

	ok, err := VerifyWithOpenPGP(string(pubKey), data, sig)
	if err != nil {
		t.Fatalf("VerifyWithOpenPGP: %v", err)
	}
	if !ok {
		t.Error("expected verification to succeed")
	}
}

func TestVerifyWithOpenPGP_WrongData(t *testing.T) {
	fingerprint := setupGPGTestKey(t)
	a := &gpgAdapter{}

	sig, err := a.Sign(fingerprint, []byte("original"))
	if err != nil {
		t.Fatalf("sign: %v", err)
	}

	pubKey, err := exec.Command("gpg", "--export", "--armor", fingerprint).Output()
	if err != nil {
		t.Fatalf("gpg export: %v", err)
	}

	ok, err := VerifyWithOpenPGP(string(pubKey), []byte("tampered"), sig)
	if err != nil {
		t.Fatalf("VerifyWithOpenPGP: %v", err)
	}
	if ok {
		t.Error("expected verification to fail for wrong data")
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

	if keys[0].GPG == nil || !keys[0].GPG.GitSigningKey {
		t.Error("expected first key (ref ends with DEADBEEF) to be marked as git signing key")
	}
	if keys[1].GPG != nil && keys[1].GPG.GitSigningKey {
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

func TestGPGAdapter_Annotate_GitIdentity(t *testing.T) {
	home := t.TempDir()
	if err := os.WriteFile(filepath.Join(home, ".gitconfig"), []byte("[user]\n\temail = test@example.com\n"), 0o600); err != nil {
		t.Fatalf("write gitconfig: %v", err)
	}
	t.Setenv("HOME", home)

	keys := []DiscoveredKey{
		{Type: "gpg", Ref: "AAAA", Description: "Test Key <test@example.com>"},
		{Type: "gpg", Ref: "BBBB", Description: "Other Key <other@example.com>"},
	}
	a := &gpgAdapter{}
	a.Annotate(keys)

	if keys[0].GPG == nil || !keys[0].GPG.GitIdentity {
		t.Error("expected first key (UID contains test@example.com) to be marked as git identity key")
	}
	if keys[1].GPG != nil && keys[1].GPG.GitIdentity {
		t.Error("expected second key not to be marked as git identity key")
	}
}

func TestGPGAdapter_Annotate_GitIdentity_NotSet(t *testing.T) {
	home := t.TempDir()
	if err := os.WriteFile(filepath.Join(home, ".gitconfig"), []byte("[user]\n\tname = Test\n"), 0o600); err != nil {
		t.Fatalf("write gitconfig: %v", err)
	}
	t.Setenv("HOME", home)

	keys := []DiscoveredKey{
		{Type: "gpg", Ref: "AAAA", Description: "Test Key <test@example.com>"},
	}
	a := &gpgAdapter{}
	a.Annotate(keys)

	if keys[0].GPG != nil && keys[0].GPG.GitIdentity {
		t.Error("expected no git_identity annotation when user.email is not set")
	}
}

func TestGPGAdapter_Annotate_AllAnnotations(t *testing.T) {
	// Set up HOME with a .gitconfig that sets both signingkey and email.
	home := t.TempDir()
	gitconfig := "[user]\n\tsigningkey = DEADBEEF\n\temail = test@example.com\n"
	if err := os.WriteFile(filepath.Join(home, ".gitconfig"), []byte(gitconfig), 0o600); err != nil {
		t.Fatalf("write gitconfig: %v", err)
	}
	t.Setenv("HOME", home)

	// Set up GNUPGHOME with a gpg.conf that sets default-key.
	gnupgHome := t.TempDir()
	if err := os.WriteFile(filepath.Join(gnupgHome, "gpg.conf"), []byte("default-key DEADBEEF\n"), 0o600); err != nil {
		t.Fatalf("write gpg.conf: %v", err)
	}
	t.Setenv("GNUPGHOME", gnupgHome)

	keys := []DiscoveredKey{
		// First key matches all three: ref ends with DEADBEEF, UID contains the git email.
		{Type: "gpg", Ref: "AABBCCDDEEFF00001111222233334444DEADBEEF", Description: "Test Key <test@example.com>"},
		// Second key matches none.
		{Type: "gpg", Ref: "FFFF000011112222333344445555666677778888", Description: "Other Key <other@example.com>"},
	}
	a := &gpgAdapter{}
	a.Annotate(keys)

	// First key should have all three annotations set.
	if keys[0].GPG == nil {
		t.Fatal("expected GPG annotations on first key, got nil")
	}
	if !keys[0].GPG.GitSigningKey {
		t.Error("expected signing_key=true on first key")
	}
	if !keys[0].GPG.DefaultKey {
		t.Error("expected default_key=true on first key")
	}
	if !keys[0].GPG.GitIdentity {
		t.Error("expected git_identity=true on first key")
	}

	// Second key should have no annotations.
	if keys[1].GPG != nil {
		t.Errorf("expected no GPG annotations on second key, got %+v", keys[1].GPG)
	}
}

// --- ExportPublicKey ---

func TestGPGAdapter_ExportPublicKey_Valid(t *testing.T) {
	fingerprint := setupGPGTestKey(t)
	a := &gpgAdapter{}

	pubkey, format, err := a.ExportPublicKey(fingerprint)
	if err != nil {
		t.Fatalf("ExportPublicKey: %v", err)
	}
	if format != "pgp" {
		t.Errorf("expected format=pgp, got %q", format)
	}
	if !strings.HasPrefix(pubkey, "-----BEGIN PGP PUBLIC KEY BLOCK-----") {
		t.Errorf("expected PGP public key block, got: %.60s...", pubkey)
	}
}

func TestGPGAdapter_ExportPublicKey_UnknownRef(t *testing.T) {
	setupGPGTestKey(t)
	a := &gpgAdapter{}

	_, _, err := a.ExportPublicKey("DEADBEEFDEADBEEFDEADBEEFDEADBEEFDEADBEEF")
	if err == nil {
		t.Error("expected error for unknown key ref")
	}
}

func TestGPGAdapter_ExportPublicKey_Roundtrip(t *testing.T) {
	fingerprint := setupGPGTestKey(t)
	a := &gpgAdapter{}

	data := []byte("hello world")
	sig, err := a.Sign(fingerprint, data)
	if err != nil {
		t.Fatalf("sign: %v", err)
	}

	pubkey, _, err := a.ExportPublicKey(fingerprint)
	if err != nil {
		t.Fatalf("ExportPublicKey: %v", err)
	}

	ok, err := VerifyWithOpenPGP(pubkey, data, sig)
	if err != nil {
		t.Fatalf("VerifyWithOpenPGP: %v", err)
	}
	if !ok {
		t.Error("expected verification to succeed using exported public key")
	}
}

func TestGPGAdapter_Discover(t *testing.T) {
	setupGPGTestKey(t) // creates a 2048-bit RSA key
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
		if k.Algorithm == "" {
			t.Error("expected non-empty Algorithm")
		}
	}
	// setupGPGTestKey generates a 2048-bit RSA key; algo number 1 → "rsa2048".
	if keys[0].Algorithm != "rsa2048" {
		t.Errorf("expected algorithm=rsa2048 for test RSA-2048 key, got %q", keys[0].Algorithm)
	}
}

func TestGPGAlgorithmLabel(t *testing.T) {
	cases := []struct {
		algoNum string
		keyLen  string
		want    string
	}{
		{"1", "4096", "rsa4096"},
		{"1", "2048", "rsa2048"},
		{"2", "4096", "rsa4096"},
		{"3", "2048", "rsa2048"},
		{"17", "2048", "dsa2048"},
		{"18", "2048", "elgamal2048"},
		{"19", "256", "ecdsa256"},
		{"19", "384", "ecdsa384"},
		{"19", "", "ecdsa"},
		{"22", "255", "ed25519"},
		{"22", "", "ed25519"},
		{"99", "512", ""},
		{"", "512", ""},
	}
	for _, tc := range cases {
		got := gpgAlgorithmLabel(tc.algoNum, tc.keyLen)
		if got != tc.want {
			t.Errorf("gpgAlgorithmLabel(%q, %q) = %q, want %q", tc.algoNum, tc.keyLen, got, tc.want)
		}
	}
}

// --- keygrip ---

func TestGPGAdapter_Keygrip_ValidKey(t *testing.T) {
	fingerprint := setupGPGTestKey(t)
	a := &gpgAdapter{}

	grip, err := a.keygrip(fingerprint)
	if err != nil {
		t.Fatalf("keygrip: %v", err)
	}
	if len(grip) != 40 {
		t.Errorf("expected 40-char keygrip, got %q (len %d)", grip, len(grip))
	}
}

func TestGPGAdapter_Keygrip_UnknownRef(t *testing.T) {
	setupGPGTestKey(t)
	a := &gpgAdapter{}

	_, err := a.keygrip("DEADBEEFDEADBEEFDEADBEEFDEADBEEFDEADBEEF")
	if err == nil {
		t.Error("expected error for unknown key ref")
	}
}

// --- keyInfo ---

func TestGPGAdapter_KeyInfo_UnprotectedKey(t *testing.T) {
	skipIfNoGPGConnectAgent(t)
	fingerprint := setupGPGTestKey(t)
	a := &gpgAdapter{}

	grip, err := a.keygrip(fingerprint)
	if err != nil {
		t.Fatalf("keygrip: %v", err)
	}

	needsPassphrase, _, err := a.keyInfo(grip)
	if err != nil {
		t.Fatalf("keyInfo: %v", err)
	}
	if needsPassphrase {
		t.Error("expected needsPassphrase=false for unprotected key")
	}
}

func TestGPGAdapter_KeyInfo_ProtectedKey_NotCached(t *testing.T) {
	skipIfNoGPGConnectAgent(t)
	fingerprint := setupProtectedGPGTestKey(t, "hunter2")
	a := &gpgAdapter{}

	grip, err := a.keygrip(fingerprint)
	if err != nil {
		t.Fatalf("keygrip: %v", err)
	}

	needsPassphrase, isCached, err := a.keyInfo(grip)
	if err != nil {
		t.Fatalf("keyInfo: %v", err)
	}
	if !needsPassphrase {
		t.Error("expected needsPassphrase=true for passphrase-protected key")
	}
	if isCached {
		t.Error("expected isCached=false for freshly created key that has never been unlocked")
	}
}

// --- preflightPassphrase ---

func TestGPGAdapter_PreflightPassphrase_UnprotectedKey(t *testing.T) {
	skipIfNoGPGConnectAgent(t)
	fingerprint := setupGPGTestKey(t)
	a := &gpgAdapter{}

	if err := a.preflightPassphrase(fingerprint); err != nil {
		t.Errorf("expected nil for unprotected key, got: %v", err)
	}
}

func TestGPGAdapter_PreflightPassphrase_ProtectedKey_NotCached(t *testing.T) {
	skipIfNoGPGConnectAgent(t)
	fingerprint := setupProtectedGPGTestKey(t, "hunter2")
	a := &gpgAdapter{}

	err := a.preflightPassphrase(fingerprint)
	if err == nil {
		t.Error("expected error for passphrase-protected key with no cached passphrase")
	}
	if !strings.Contains(err.Error(), "passphrase") {
		t.Errorf("expected error message to mention passphrase, got: %v", err)
	}
}

func TestGPGAdapter_PreflightPassphrase_UnknownRef_BestEffort(t *testing.T) {
	setupGPGTestKey(t)
	a := &gpgAdapter{}

	// Unknown ref: keygrip lookup fails; best-effort should return nil.
	err := a.preflightPassphrase("DEADBEEFDEADBEEFDEADBEEFDEADBEEFDEADBEEF")
	if err != nil {
		t.Errorf("expected nil for unknown ref (best-effort), got: %v", err)
	}
}

// --- Sign blocked by preflight ---

func TestGPGAdapter_Sign_BlockedByPassphraseCheck(t *testing.T) {
	skipIfNoGPGConnectAgent(t)
	fingerprint := setupProtectedGPGTestKey(t, "hunter2")
	a := &gpgAdapter{}

	_, err := a.Sign(fingerprint, []byte("hello"))
	if err == nil {
		t.Error("expected error when signing with a locked passphrase-protected key")
	}
	if !strings.Contains(err.Error(), "passphrase") {
		t.Errorf("expected passphrase error from preflight, got: %v", err)
	}
}

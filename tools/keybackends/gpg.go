package keybackends

import (
	"bytes"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"time"
)

// gpgAdapter delegates all crypto operations to the gpg binary via subprocess.
// The ref is the GPG key fingerprint or any key ID accepted by --local-user /
// --recipient.
type gpgAdapter struct{}

func newGPGAdapter() (*gpgAdapter, error) {
	if _, err := exec.LookPath("gpg"); err != nil {
		return nil, fmt.Errorf("gpg binary not found in PATH: %w", err)
	}
	return &gpgAdapter{}, nil
}

func (g *gpgAdapter) Sign(ref string, data []byte) ([]byte, error) {
	if err := g.preflightPassphrase(ref); err != nil {
		return nil, err
	}
	cmd := exec.Command("gpg",
		"--batch", "--yes",
		"--detach-sign",
		"--local-user", ref,
		"--output", "-",
		"-",
	)
	cmd.Stdin = bytes.NewReader(data)
	var out, stderr bytes.Buffer
	cmd.Stdout = &out
	cmd.Stderr = &stderr
	if err := cmd.Run(); err != nil {
		return nil, fmt.Errorf("gpg sign: %v: %s", err, stderr.String())
	}
	return out.Bytes(), nil
}

// preflightPassphrase checks whether the key identified by ref has a
// passphrase that gpg-agent does not currently have cached. It is
// best-effort: if the check cannot be completed (gpg-connect-agent
// unavailable, key not found, etc.) it returns nil and lets the
// subsequent GPG operation fail with its own error.
func (g *gpgAdapter) preflightPassphrase(ref string) error {
	grip, err := g.keygrip(ref)
	if err != nil {
		return nil // best-effort: proceed and let GPG fail naturally
	}
	needsPassphrase, isCached, err := g.keyInfo(grip)
	if err != nil {
		return nil // best-effort: proceed and let GPG fail naturally
	}
	if needsPassphrase && !isCached {
		return fmt.Errorf("key %q has a passphrase and gpg-agent does not have it cached — unlock the key in a terminal first (e.g. gpg --sign /dev/null)", ref)
	}
	return nil
}

// keygrip returns the keygrip for the first secret key matching ref by
// parsing the output of gpg --with-keygrip --list-secret-keys --with-colons.
func (g *gpgAdapter) keygrip(ref string) (string, error) {
	out, err := exec.Command("gpg", "--with-keygrip", "--list-secret-keys", "--with-colons", ref).Output()
	if err != nil {
		return "", fmt.Errorf("gpg list-secret-keys: %w", err)
	}
	for _, line := range strings.Split(string(out), "\n") {
		parts := strings.Split(line, ":")
		if len(parts) >= 10 && parts[0] == "grp" && parts[9] != "" {
			return parts[9], nil
		}
	}
	return "", fmt.Errorf("keygrip not found for key %q", ref)
}

// keyInfo queries gpg-agent for the passphrase protection status of a key
// identified by its keygrip. Returns (needsPassphrase, isCached, error).
// The KEYINFO response fields are:
//
//	S KEYINFO <grip> <type> <serialno> <idstr> <cached> <protection> ...
//
// cached:     "1" = agent has passphrase cached, "-" = not cached
// protection: "P" = key is passphrase-protected, "C" = no passphrase
func (g *gpgAdapter) keyInfo(grip string) (needsPassphrase bool, isCached bool, err error) {
	out, err := exec.Command("gpg-connect-agent", fmt.Sprintf("KEYINFO %s", grip), "/bye").Output()
	if err != nil {
		return false, false, fmt.Errorf("gpg-connect-agent: %w", err)
	}
	for _, line := range strings.Split(string(out), "\n") {
		fields := strings.Fields(line)
		if len(fields) >= 8 && fields[0] == "S" && fields[1] == "KEYINFO" {
			return fields[7] == "P", fields[6] == "1", nil
		}
	}
	return false, false, fmt.Errorf("unexpected gpg-connect-agent output: %q", string(out))
}

// VerifyWithOpenPGP verifies an OpenPGP binary or armored detached signature
// against data using a PGP public key block. The key is imported into a
// temporary keyring so the caller's keyring is not modified.
func VerifyWithOpenPGP(pgpPublicKey string, data, sig []byte) (bool, error) {
	if _, err := exec.LookPath("gpg"); err != nil {
		return false, fmt.Errorf("gpg binary not found in PATH: %w", err)
	}

	dir, err := os.MkdirTemp("", "gpg-openpgp-verify-*")
	if err != nil {
		return false, fmt.Errorf("could not create temp dir: %w", err)
	}
	defer func() {
		exec.Command("gpgconf", "--homedir", dir, "--kill", "gpg-agent").Run() //nolint:errcheck
		os.RemoveAll(dir)
	}()
	if err := os.Chmod(dir, 0o700); err != nil {
		return false, fmt.Errorf("could not secure temp dir: %w", err)
	}

	importCmd := exec.Command("gpg", "--homedir", dir, "--batch", "--no-autostart", "--import")
	importCmd.Stdin = strings.NewReader(pgpPublicKey)
	if out, err := importCmd.CombinedOutput(); err != nil {
		return false, fmt.Errorf("gpg import public key: %v: %s", err, out)
	}

	dataPath := filepath.Join(dir, "data")
	if err := os.WriteFile(dataPath, data, 0o600); err != nil {
		return false, fmt.Errorf("could not write temp data file: %w", err)
	}

	sigPath := filepath.Join(dir, "sig.gpg")
	if err := os.WriteFile(sigPath, sig, 0o600); err != nil {
		return false, fmt.Errorf("could not write temp sig file: %w", err)
	}

	cmd := exec.Command("gpg", "--homedir", dir, "--batch", "--no-autostart", "--trust-model", "always", "--verify", sigPath, dataPath)
	if err := cmd.Run(); err != nil {
		return false, nil
	}
	return true, nil
}

func (g *gpgAdapter) Verify(_ string, data, sig []byte) (bool, error) {
	dir, err := os.MkdirTemp("", "gpg-verify-*")
	if err != nil {
		return false, fmt.Errorf("could not create temp dir: %w", err)
	}
	defer os.RemoveAll(dir)
	if err := os.Chmod(dir, 0o700); err != nil {
		return false, fmt.Errorf("could not secure temp dir: %w", err)
	}

	dataPath := filepath.Join(dir, "data")
	if err := os.WriteFile(dataPath, data, 0o600); err != nil {
		return false, fmt.Errorf("could not write temp data file: %w", err)
	}

	sigPath := filepath.Join(dir, "sig.gpg")
	if err := os.WriteFile(sigPath, sig, 0o600); err != nil {
		return false, fmt.Errorf("could not write temp sig file: %w", err)
	}

	cmd := exec.Command("gpg", "--batch", "--verify", sigPath, dataPath)
	if err := cmd.Run(); err != nil {
		return false, nil
	}
	return true, nil
}

func (g *gpgAdapter) Encrypt(ref string, plaintext []byte) ([]byte, error) {
	cmd := exec.Command("gpg",
		"--batch", "--yes",
		"--armor",
		"--encrypt",
		"--recipient", ref,
		"--output", "-",
		"-",
	)
	cmd.Stdin = bytes.NewReader(plaintext)
	var out, stderr bytes.Buffer
	cmd.Stdout = &out
	cmd.Stderr = &stderr
	if err := cmd.Run(); err != nil {
		return nil, fmt.Errorf("gpg encrypt: %v: %s", err, stderr.String())
	}
	return out.Bytes(), nil
}

func (g *gpgAdapter) Discover() ([]DiscoveredKey, error) {
	cmd := exec.Command("gpg", "--list-secret-keys", "--with-colons")
	out, err := cmd.Output()
	if err != nil {
		return nil, fmt.Errorf("gpg list-secret-keys: %w", err)
	}

	var keys []DiscoveredKey
	var currentFP, currentExpiry, currentAlgorithm string
	for _, line := range strings.Split(string(out), "\n") {
		parts := strings.Split(line, ":")
		if len(parts) < 10 {
			continue
		}
		switch parts[0] {
		case "sec":
			currentFP = ""
			currentExpiry = parseGPGExpiry(parts[6])
			currentAlgorithm = gpgAlgorithmLabel(parts[3], parts[2])
		case "fpr":
			if currentFP == "" {
				currentFP = parts[9]
			}
		case "uid":
			if currentFP != "" {
				keys = append(keys, DiscoveredKey{
					Type:            "gpg",
					Ref:             currentFP,
					Description:     parts[9],
					Algorithm:       currentAlgorithm,
					Expiry:          currentExpiry,
					AdvisoryWarning: AdvisoryWarningForAlgorithm(currentAlgorithm),
				})
				currentFP = "" // one entry per key using the primary UID
			}
		}
	}
	return keys, nil
}

// gpgAlgorithmLabel maps a GPG public-key algorithm number and key-length field
// (both from --list-secret-keys --with-colons) to a human-readable label such
// as "rsa4096" or "ed25519". Returns empty string for unknown algorithm numbers.
func gpgAlgorithmLabel(algoNum, keyLen string) string {
	switch algoNum {
	case "1", "2", "3":
		return "rsa" + keyLen
	case "17":
		return "dsa" + keyLen
	case "18":
		return "elgamal" + keyLen
	case "19":
		if keyLen != "" {
			return "ecdsa" + keyLen
		}
		return "ecdsa"
	case "22":
		return "ed25519"
	default:
		return ""
	}
}

// parseGPGExpiry converts a GPG colon-format expiry field (Unix timestamp or
// empty) into an RFC3339 date string, or returns empty if there is no expiry.
func parseGPGExpiry(field string) string {
	if field == "" {
		return ""
	}
	ts, err := strconv.ParseInt(field, 10, 64)
	if err != nil {
		return ""
	}
	return time.Unix(ts, 0).UTC().Format(time.RFC3339)
}

func (g *gpgAdapter) Annotate(keys []DiscoveredKey) {
	g.annotateGitSigningKey(keys)
	g.annotateGPGDefaultKey(keys)
	g.annotateGitIdentity(keys)
}

func (g *gpgAdapter) annotateGitSigningKey(keys []DiscoveredKey) {
	out, err := exec.Command("git", "config", "--global", "user.signingkey").Output()
	if err != nil {
		return
	}
	signingKey := strings.ToUpper(strings.TrimSpace(string(out)))
	if signingKey == "" {
		return
	}
	for i := range keys {
		if strings.HasSuffix(strings.ToUpper(keys[i].Ref), signingKey) {
			if keys[i].GPG == nil {
				keys[i].GPG = &GPGAnnotations{}
			}
			keys[i].GPG.GitSigningKey = true
		}
	}
}

func (g *gpgAdapter) annotateGPGDefaultKey(keys []DiscoveredKey) {
	defaultKey := gpgConfDefaultKey()
	if defaultKey == "" {
		return
	}
	for i := range keys {
		if strings.HasSuffix(strings.ToUpper(keys[i].Ref), strings.ToUpper(defaultKey)) {
			if keys[i].GPG == nil {
				keys[i].GPG = &GPGAnnotations{}
			}
			keys[i].GPG.DefaultKey = true
		}
	}
}

func (g *gpgAdapter) annotateGitIdentity(keys []DiscoveredKey) {
	out, err := exec.Command("git", "config", "--global", "user.email").Output()
	if err != nil {
		return
	}
	email := strings.TrimSpace(string(out))
	if email == "" {
		return
	}
	for i := range keys {
		if strings.Contains(keys[i].Description, email) {
			if keys[i].GPG == nil {
				keys[i].GPG = &GPGAnnotations{}
			}
			keys[i].GPG.GitIdentity = true
		}
	}
}

// gpgConfDefaultKey reads the default-key setting from gpg.conf, checking
// $GNUPGHOME first and falling back to ~/.gnupg.
func gpgConfDefaultKey() string {
	gnupgHome := os.Getenv("GNUPGHOME")
	if gnupgHome == "" {
		home, err := os.UserHomeDir()
		if err != nil {
			return ""
		}
		gnupgHome = filepath.Join(home, ".gnupg")
	}
	data, err := os.ReadFile(filepath.Join(gnupgHome, "gpg.conf"))
	if err != nil {
		return ""
	}
	for _, line := range strings.Split(string(data), "\n") {
		line = strings.TrimSpace(line)
		if strings.HasPrefix(line, "#") {
			continue
		}
		fields := strings.Fields(line)
		if len(fields) >= 2 && strings.ToLower(fields[0]) == "default-key" {
			return fields[1]
		}
	}
	return ""
}

func (g *gpgAdapter) KeyAlgorithm(ref string) string {
	out, err := exec.Command("gpg", "--list-secret-keys", "--with-colons", ref).Output()
	if err != nil {
		return ""
	}
	for _, line := range strings.Split(string(out), "\n") {
		parts := strings.Split(line, ":")
		if len(parts) >= 4 && parts[0] == "sec" {
			return gpgAlgorithmLabel(parts[3], parts[2])
		}
	}
	return ""
}

func (g *gpgAdapter) ExportPublicKey(ref string) (string, string, error) {
	out, err := exec.Command("gpg", "--armor", "--export", ref).Output()
	if err != nil {
		return "", "", fmt.Errorf("gpg export: %w", err)
	}
	if strings.TrimSpace(string(out)) == "" {
		return "", "", fmt.Errorf("no public key found for ref %q", ref)
	}
	return string(out), "pgp", nil
}

func (g *gpgAdapter) Decrypt(_ string, ciphertext []byte) ([]byte, error) {
	cmd := exec.Command("gpg",
		"--batch", "--yes",
		"--decrypt",
		"--output", "-",
		"-",
	)
	cmd.Stdin = bytes.NewReader(ciphertext)
	var out, stderr bytes.Buffer
	cmd.Stdout = &out
	cmd.Stderr = &stderr
	if err := cmd.Run(); err != nil {
		return nil, fmt.Errorf("gpg decrypt: %v: %s", err, stderr.String())
	}
	return out.Bytes(), nil
}

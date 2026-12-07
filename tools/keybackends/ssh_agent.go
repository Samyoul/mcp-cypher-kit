package keybackends

import (
	"bufio"
	"crypto/x509"
	"encoding/pem"
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strings"

	"golang.org/x/crypto/ssh"
	"golang.org/x/crypto/ssh/agent"
)

// sshAgentAdapter signs data via the SSH agent protocol. The ref is matched
// against each key's comment or SHA256 fingerprint. Encrypt and Decrypt are
// not supported -- SSH agents are sign-only.
type sshAgentAdapter struct {
	dial func() (agent.Agent, func(), error)
}

func newSSHAgentAdapter() (*sshAgentAdapter, error) {
	if os.Getenv("SSH_AUTH_SOCK") == "" {
		return nil, fmt.Errorf("SSH_AUTH_SOCK is not set; is ssh-agent running?")
	}
	return &sshAgentAdapter{dial: dialSSHAgent}, nil
}

func dialSSHAgent() (agent.Agent, func(), error) {
	conn, err := net.Dial("unix", os.Getenv("SSH_AUTH_SOCK"))
	if err != nil {
		return nil, nil, fmt.Errorf("could not connect to ssh-agent: %w", err)
	}
	return agent.NewClient(conn), func() { conn.Close() }, nil
}

func (s *sshAgentAdapter) findKey(ag agent.Agent, ref string) (ssh.PublicKey, error) {
	keys, err := ag.List()
	if err != nil {
		return nil, fmt.Errorf("could not list ssh-agent keys: %w", err)
	}
	for _, key := range keys {
		if key.Comment == ref || ssh.FingerprintSHA256(key) == ref {
			return key, nil
		}
	}
	return nil, fmt.Errorf("no key in ssh-agent matches %q (use comment or SHA256 fingerprint)", ref)
}

func (s *sshAgentAdapter) Sign(ref string, data []byte) ([]byte, error) {
	ag, close, err := s.dial()
	if err != nil {
		return nil, err
	}
	defer close()

	key, err := s.findKey(ag, ref)
	if err != nil {
		return nil, err
	}
	sig, err := ag.Sign(key, data)
	if err != nil {
		return nil, fmt.Errorf("ssh-agent sign failed: %w", err)
	}
	return ssh.Marshal(*sig), nil
}

func (s *sshAgentAdapter) Verify(ref string, data, sigBytes []byte) (bool, error) {
	ag, close, err := s.dial()
	if err != nil {
		return false, err
	}
	defer close()

	key, err := s.findKey(ag, ref)
	if err != nil {
		return false, err
	}
	var sig ssh.Signature
	if err := ssh.Unmarshal(sigBytes, &sig); err != nil {
		return false, fmt.Errorf("could not parse ssh signature: %w", err)
	}
	if err := key.Verify(data, &sig); err != nil {
		return false, nil
	}
	return true, nil
}

func (s *sshAgentAdapter) Discover() ([]DiscoveredKey, error) {
	ag, close, err := s.dial()
	if err != nil {
		return nil, err
	}
	defer close()

	agentKeys, err := ag.List()
	if err != nil {
		return nil, fmt.Errorf("could not list ssh-agent keys: %w", err)
	}

	keys := make([]DiscoveredKey, 0, len(agentKeys))
	for _, key := range agentKeys {
		ref := key.Comment
		if ref == "" {
			ref = ssh.FingerprintSHA256(key)
		}
		keys = append(keys, DiscoveredKey{
			Type:            "ssh-agent",
			Ref:             ref,
			Algorithm:       key.Type(),
			Description:     fmt.Sprintf("%s %s", key.Type(), ssh.FingerprintSHA256(key)),
			AdvisoryWarning: AdvisoryWarningForAlgorithm(key.Type()),
		})
	}
	return keys, nil
}

func (s *sshAgentAdapter) Annotate(keys []DiscoveredKey) {
	home, err := os.UserHomeDir()
	if err != nil {
		return
	}
	identityFiles := sshConfigIdentityFiles(filepath.Join(home, ".ssh", "config"))
	if len(identityFiles) == 0 {
		return
	}

	fpToFiles := map[string][]string{}
	for _, path := range identityFiles {
		fp := sshKeygenFingerprint(path)
		if fp != "" {
			fpToFiles[fp] = append(fpToFiles[fp], path)
		}
	}

	for i := range keys {
		for fp, paths := range fpToFiles {
			if strings.Contains(keys[i].Description, fp) {
				if keys[i].SSH == nil {
					keys[i].SSH = &SSHAnnotations{}
				}
				keys[i].SSH.IdentityFiles = append(keys[i].SSH.IdentityFiles, paths...)
			}
		}
	}
}

// sshConfigIdentityFiles returns all unique IdentityFile paths from an ssh
// config file, with ~ expanded to the home directory.
func sshConfigIdentityFiles(configPath string) []string {
	f, err := os.Open(configPath)
	if err != nil {
		return nil
	}
	defer f.Close()

	home, _ := os.UserHomeDir()
	var paths []string
	seen := map[string]bool{}
	scanner := bufio.NewScanner(f)
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if !strings.HasPrefix(strings.ToLower(line), "identityfile") {
			continue
		}
		parts := strings.Fields(line)
		if len(parts) < 2 {
			continue
		}
		path := parts[1]
		if strings.HasPrefix(path, "~/") {
			path = filepath.Join(home, path[2:])
		}
		if !seen[path] {
			seen[path] = true
			paths = append(paths, path)
		}
	}
	return paths
}

// sshKeygenFingerprint returns the SHA256 fingerprint for a key file, or empty
// string if the file cannot be read or ssh-keygen is unavailable.
func sshKeygenFingerprint(path string) string {
	out, err := exec.Command("ssh-keygen", "-l", "-E", "sha256", "-f", path).Output()
	if err != nil {
		return ""
	}
	// Output format: "256 SHA256:xxxx comment (TYPE)"
	for _, field := range strings.Fields(string(out)) {
		if strings.HasPrefix(field, "SHA256:") {
			return field
		}
	}
	return ""
}

func (s *sshAgentAdapter) ExportPublicKey(ref string) (string, string, error) {
	ag, close, err := s.dial()
	if err != nil {
		return "", "", err
	}
	defer close()

	key, err := s.findKey(ag, ref)
	if err != nil {
		return "", "", err
	}

	// agent.Key does not implement ssh.CryptoPublicKey directly; parse the
	// wire-format blob to get a concrete ssh.PublicKey that does.
	parsed, err := ssh.ParsePublicKey(key.Marshal())
	if err != nil {
		return "", "", fmt.Errorf("could not parse key blob: %w", err)
	}
	cryptoKey, ok := parsed.(ssh.CryptoPublicKey)
	if !ok {
		return "", "", fmt.Errorf("key type %T does not expose a crypto.PublicKey", parsed)
	}
	der, err := x509.MarshalPKIXPublicKey(cryptoKey.CryptoPublicKey())
	if err != nil {
		return "", "", fmt.Errorf("could not marshal public key: %w", err)
	}
	block := &pem.Block{Type: "PUBLIC KEY", Bytes: der}
	return string(pem.EncodeToMemory(block)), "pem", nil
}

func (s *sshAgentAdapter) KeyAlgorithm(ref string) string {
	ag, close, err := s.dial()
	if err != nil {
		return ""
	}
	defer close()
	key, err := s.findKey(ag, ref)
	if err != nil {
		return ""
	}
	return key.Type()
}

func (s *sshAgentAdapter) Encrypt(_ string, _ []byte) ([]byte, error) {
	return nil, errOpNotSupported
}

func (s *sshAgentAdapter) Decrypt(_ string, _ []byte) ([]byte, error) {
	return nil, errOpNotSupported
}

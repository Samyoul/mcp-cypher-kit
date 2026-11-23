package keyadapters

import (
	"fmt"
	"os/exec"
	"strings"
)

// keychainAdapter is a placeholder for macOS Keychain integration.
// Full implementation requires the Security framework via CGO.
type keychainAdapter struct{}

func (k *keychainAdapter) Sign(_ string, _ []byte) ([]byte, error) {
	return nil, errOpNotSupported
}

func (k *keychainAdapter) Verify(_ string, _, _ []byte) (bool, error) {
	return false, errOpNotSupported
}

func (k *keychainAdapter) Encrypt(_ string, _ []byte) ([]byte, error) {
	return nil, errOpNotSupported
}

func (k *keychainAdapter) Decrypt(_ string, _ []byte) ([]byte, error) {
	return nil, errOpNotSupported
}

func (k *keychainAdapter) Discover() ([]DiscoveredKey, error) {
	if _, err := exec.LookPath("security"); err != nil {
		return nil, fmt.Errorf("security binary not found (not macOS?)")
	}
	cmd := exec.Command("security", "find-identity", "-v")
	out, err := cmd.Output()
	if err != nil {
		return nil, fmt.Errorf("security find-identity: %w", err)
	}

	var keys []DiscoveredKey
	for _, line := range strings.Split(string(out), "\n") {
		line = strings.TrimSpace(line)
		// Lines look like: 1) HASH "Subject Name"
		paren := strings.Index(line, ") ")
		quote := strings.Index(line, `"`)
		if paren < 0 || quote < 0 || quote < paren {
			continue
		}
		hash := strings.TrimSpace(line[paren+2 : quote])
		name := strings.Trim(line[quote:], `"`)
		if hash == "" || strings.Contains(hash, " ") {
			continue
		}
		keys = append(keys, DiscoveredKey{
			Type:        "keychain",
			Ref:         name,
			Description: hash,
		})
	}
	return keys, nil
}

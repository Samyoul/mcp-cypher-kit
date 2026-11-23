package keyadapters

import (
	"errors"
	"fmt"
)

var errOpNotSupported = errors.New("operation not supported by this key type")

// Adapter performs cryptographic operations by delegating to a native key
// handler. Implementations must not expose raw key material.
type Adapter interface {
	Sign(ref string, data []byte) ([]byte, error)
	Verify(ref string, data, sig []byte) (bool, error)
	Encrypt(ref string, plaintext []byte) ([]byte, error)
	Decrypt(ref string, ciphertext []byte) ([]byte, error)
}

// DiscoveredKey is a key found during auto-discovery.
type DiscoveredKey struct {
	Type          string `json:"type"`
	Ref           string `json:"ref"`
	Description   string `json:"description,omitempty"`
	Expiry        string `json:"expiry,omitempty"`          // RFC3339 date, or empty if no expiry
	Expired          bool     `json:"expired,omitempty"`            // true if the key's expiry date is in the past
	GitSigningKey    bool     `json:"git_signing_key,omitempty"`    // true if this key matches git config user.signingkey
	GPGDefaultKey    bool     `json:"gpg_default_key,omitempty"`    // true if this key is set as default-key in gpg.conf
	SSHIdentityFiles []string `json:"ssh_identity_files,omitempty"` // ~/.ssh/config IdentityFile paths that reference this key
}

// Discoverer is an optional extension of Adapter for key types that can
// enumerate available keys from their underlying key store.
type Discoverer interface {
	Discover() ([]DiscoveredKey, error)
}

// Annotator is an optional extension of Adapter for key types that can
// enrich their own discovered keys with additional metadata after discovery.
type Annotator interface {
	Annotate(keys []DiscoveredKey)
}

// AdapterFor returns the Adapter implementation for the given key type.
func AdapterFor(keyType string) (Adapter, error) {
	switch keyType {
	case "env":
		return &envAdapter{}, nil
	case "gpg":
		return newGPGAdapter()
	case "ssh-agent":
		return newSSHAgentAdapter()
	case "keychain":
		return &keychainAdapter{}, nil
	default:
		return nil, fmt.Errorf("unknown key type %q", keyType)
	}
}

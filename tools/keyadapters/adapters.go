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

// AdapterFor returns the Adapter implementation for the given key type.
func AdapterFor(keyType string) (Adapter, error) {
	switch keyType {
	case "env":
		return &envAdapter{}, nil
	case "gpg":
		return &gpgAdapter{}, nil
	case "ssh-agent":
		return newSSHAgentAdapter(), nil
	case "keychain":
		return &keychainAdapter{}, nil
	default:
		return nil, fmt.Errorf("unknown key type %q", keyType)
	}
}

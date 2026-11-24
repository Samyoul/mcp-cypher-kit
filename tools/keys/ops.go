package keys

import (
	"fmt"

	"github.com/Samyoul/mcp-cypher-kit/tools/keybackends"
)

func resolveAdapter(name string) (keybackends.Adapter, Entry, error) {
	reg, err := loadRegistry()
	if err != nil {
		return nil, Entry{}, err
	}
	entry, ok := reg.Keys[name]
	if !ok {
		return nil, Entry{}, fmt.Errorf("no key registered with name %q", name)
	}
	backend, err := keybackends.AdapterFor(entry.Type)
	if err != nil {
		return nil, Entry{}, err
	}
	return backend, entry, nil
}

// Sign signs data with the named registered key. Returns the signature bytes and key type.
func Sign(keyName string, data []byte) ([]byte, string, error) {
	backend, entry, err := resolveAdapter(keyName)
	if err != nil {
		return nil, "", err
	}
	sig, err := backend.Sign(entry.Ref, data)
	if err != nil {
		return nil, "", fmt.Errorf("sign failed: %v", err)
	}
	return sig, entry.Type, nil
}

// Verify checks a signature against the named registered key.
func Verify(keyName string, data, sig []byte) (bool, string, error) {
	backend, entry, err := resolveAdapter(keyName)
	if err != nil {
		return false, "", err
	}
	ok, err := backend.Verify(entry.Ref, data, sig)
	if err != nil {
		return false, "", fmt.Errorf("verify failed: %v", err)
	}
	return ok, entry.Type, nil
}

// Encrypt encrypts plaintext with the named registered key. Returns ciphertext and key type.
func Encrypt(keyName string, plaintext []byte) ([]byte, string, error) {
	backend, entry, err := resolveAdapter(keyName)
	if err != nil {
		return nil, "", err
	}
	ciphertext, err := backend.Encrypt(entry.Ref, plaintext)
	if err != nil {
		return nil, "", fmt.Errorf("encrypt failed: %v", err)
	}
	return ciphertext, entry.Type, nil
}

// Decrypt decrypts ciphertext with the named registered key. Returns plaintext and key type.
func Decrypt(keyName string, ciphertext []byte) ([]byte, string, error) {
	backend, entry, err := resolveAdapter(keyName)
	if err != nil {
		return nil, "", err
	}
	plaintext, err := backend.Decrypt(entry.Ref, ciphertext)
	if err != nil {
		return nil, "", fmt.Errorf("decrypt failed: %v", err)
	}
	return plaintext, entry.Type, nil
}

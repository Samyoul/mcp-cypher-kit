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

// Sign signs data with the named registered key. Returns the signature bytes,
// key type, and algorithm string (e.g. "ssh-ed25519", "P-256", "ed25519").
// Algorithm is empty if the backend does not implement AlgorithmInspector.
func Sign(keyName string, data []byte) ([]byte, string, string, error) {
	backend, entry, err := resolveAdapter(keyName)
	if err != nil {
		return nil, "", "", err
	}
	sig, err := backend.Sign(entry.Ref, data)
	if err != nil {
		return nil, "", "", fmt.Errorf("sign failed: %v", err)
	}
	var algorithm string
	if ai, ok := backend.(keybackends.AlgorithmInspector); ok {
		algorithm = ai.KeyAlgorithm(entry.Ref)
	}
	return sig, entry.Type, algorithm, nil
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

// ExportPublicKey returns the public key material for the named registered key
// in a format accepted by file_verify. format is "pgp" or "pem".
func ExportPublicKey(keyName string) (pubkey string, format string, keyType string, err error) {
	reg, err := loadRegistry()
	if err != nil {
		return "", "", "", err
	}
	entry, ok := reg.Keys[keyName]
	if !ok {
		return "", "", "", fmt.Errorf("no key registered with name %q", keyName)
	}
	backend, err := keybackends.AdapterFor(entry.Type)
	if err != nil {
		return "", "", "", err
	}
	exp, ok := backend.(keybackends.Exporter)
	if !ok {
		return "", "", "", fmt.Errorf("key type %q does not support public key export", entry.Type)
	}
	pubkey, format, err = exp.ExportPublicKey(entry.Ref)
	if err != nil {
		return "", "", "", err
	}
	return pubkey, format, entry.Type, nil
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

package keyadapters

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

package tools

import (
	"fmt"
	"os"

	"gopkg.in/yaml.v3"
)

// sidecarFile is the canonical signature sidecar format written by file_sign
// and read by file_verify. The file lives next to the signed file at <path>.sig.yaml.
type sidecarFile struct {
	File          string `yaml:"file"`
	HashAlgorithm string `yaml:"hash_algorithm"`
	Hash          string `yaml:"hash"`
	Signature     string `yaml:"signature"`
	KeyType       string `yaml:"key_type"`
	KeyName       string `yaml:"key_name"`
	SignedAt      string `yaml:"signed_at"`
	PublicKey     string `yaml:"public_key"`
}

// sidecarPath returns the conventional sidecar path for a given file: <path>.sig.yaml.
func sidecarPath(filePath string) string {
	return filePath + ".sig.yaml"
}

func writeSidecar(path string, s sidecarFile) error {
	data, err := yaml.Marshal(s)
	if err != nil {
		return fmt.Errorf("could not marshal sidecar: %w", err)
	}
	if err := os.WriteFile(path, data, 0o600); err != nil {
		return fmt.Errorf("could not write sidecar: %w", err)
	}
	return nil
}

func readSidecar(path string) (sidecarFile, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return sidecarFile{}, fmt.Errorf("could not read sidecar: %w", err)
	}
	var s sidecarFile
	if err := yaml.Unmarshal(data, &s); err != nil {
		return sidecarFile{}, fmt.Errorf("could not parse sidecar: %w", err)
	}
	return s, nil
}

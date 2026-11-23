package keyadapters

import (
	"bytes"
	"fmt"
	"os"
	"os/exec"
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
	cmd := exec.Command("gpg",
		"--batch", "--yes",
		"--armor",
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

func (g *gpgAdapter) Verify(_ string, data, sig []byte) (bool, error) {
	dataFile, err := os.CreateTemp("", "gpg-data-*")
	if err != nil {
		return false, fmt.Errorf("could not create temp file: %w", err)
	}
	defer os.Remove(dataFile.Name())
	if _, err := dataFile.Write(data); err != nil {
		return false, err
	}
	dataFile.Close()

	sigFile, err := os.CreateTemp("", "gpg-sig-*.asc")
	if err != nil {
		return false, fmt.Errorf("could not create temp file: %w", err)
	}
	defer os.Remove(sigFile.Name())
	if _, err := sigFile.Write(sig); err != nil {
		return false, err
	}
	sigFile.Close()

	cmd := exec.Command("gpg", "--batch", "--verify", sigFile.Name(), dataFile.Name())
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

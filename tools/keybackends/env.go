package keybackends

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"fmt"
	"os"
)

// envAdapter resolves key material from an environment variable containing a
// PEM-encoded private (or public) key and performs crypto operations in Go.
type envAdapter struct{}

func (e *envAdapter) loadPrivateKey(ref string) (crypto.PrivateKey, error) {
	pemStr := os.Getenv(ref)
	if pemStr == "" {
		return nil, fmt.Errorf("environment variable %q is not set", ref)
	}
	block, _ := pem.Decode([]byte(pemStr))
	if block == nil {
		return nil, fmt.Errorf("environment variable %q does not contain a valid PEM block", ref)
	}
	switch block.Type {
	case "EC PRIVATE KEY":
		return x509.ParseECPrivateKey(block.Bytes)
	case "RSA PRIVATE KEY":
		return x509.ParsePKCS1PrivateKey(block.Bytes)
	case "PRIVATE KEY":
		return x509.ParsePKCS8PrivateKey(block.Bytes)
	default:
		return nil, fmt.Errorf("unsupported PEM type %q for private key", block.Type)
	}
}

func (e *envAdapter) loadPublicKey(ref string) (crypto.PublicKey, error) {
	pemStr := os.Getenv(ref)
	if pemStr == "" {
		return nil, fmt.Errorf("environment variable %q is not set", ref)
	}
	block, _ := pem.Decode([]byte(pemStr))
	if block == nil {
		return nil, fmt.Errorf("environment variable %q does not contain a valid PEM block", ref)
	}
	switch block.Type {
	case "EC PRIVATE KEY":
		priv, err := x509.ParseECPrivateKey(block.Bytes)
		if err != nil {
			return nil, err
		}
		return &priv.PublicKey, nil
	case "RSA PRIVATE KEY":
		priv, err := x509.ParsePKCS1PrivateKey(block.Bytes)
		if err != nil {
			return nil, err
		}
		return &priv.PublicKey, nil
	case "PRIVATE KEY":
		priv, err := x509.ParsePKCS8PrivateKey(block.Bytes)
		if err != nil {
			return nil, err
		}
		switch k := priv.(type) {
		case *ecdsa.PrivateKey:
			return &k.PublicKey, nil
		case *rsa.PrivateKey:
			return &k.PublicKey, nil
		case ed25519.PrivateKey:
			return k.Public(), nil
		default:
			return nil, fmt.Errorf("unsupported PKCS8 key type %T", priv)
		}
	case "PUBLIC KEY":
		return x509.ParsePKIXPublicKey(block.Bytes)
	case "RSA PUBLIC KEY":
		return x509.ParsePKCS1PublicKey(block.Bytes)
	default:
		return nil, fmt.Errorf("unsupported PEM type %q for public key", block.Type)
	}
}

func (e *envAdapter) Sign(ref string, data []byte) ([]byte, error) {
	priv, err := e.loadPrivateKey(ref)
	if err != nil {
		return nil, err
	}
	switch k := priv.(type) {
	case *ecdsa.PrivateKey:
		digest := sha256.Sum256(data)
		return ecdsa.SignASN1(rand.Reader, k, digest[:])
	case *rsa.PrivateKey:
		digest := sha256.Sum256(data)
		return rsa.SignPKCS1v15(rand.Reader, k, crypto.SHA256, digest[:])
	case ed25519.PrivateKey:
		// Ed25519 signs the message directly without pre-hashing.
		return ed25519.Sign(k, data), nil
	default:
		return nil, fmt.Errorf("unsupported private key type %T", priv)
	}
}

func (e *envAdapter) Verify(ref string, data, sig []byte) (bool, error) {
	pub, err := e.loadPublicKey(ref)
	if err != nil {
		return false, err
	}
	switch k := pub.(type) {
	case *ecdsa.PublicKey:
		digest := sha256.Sum256(data)
		return ecdsa.VerifyASN1(k, digest[:], sig), nil
	case *rsa.PublicKey:
		digest := sha256.Sum256(data)
		return rsa.VerifyPKCS1v15(k, crypto.SHA256, digest[:], sig) == nil, nil
	case ed25519.PublicKey:
		return ed25519.Verify(k, data, sig), nil
	default:
		return false, fmt.Errorf("unsupported public key type %T", pub)
	}
}

// VerifyWithPEM verifies sig over data using a PEM-encoded public key.
// Supports RSA (PKCS1v15 SHA-256), ECDSA (ASN.1 SHA-256), and Ed25519.
func VerifyWithPEM(pemKey string, data, sig []byte) (bool, error) {
	block, _ := pem.Decode([]byte(pemKey))
	if block == nil {
		return false, errors.New("invalid PEM block")
	}
	var (
		pub crypto.PublicKey
		err error
	)
	switch block.Type {
	case "PUBLIC KEY":
		pub, err = x509.ParsePKIXPublicKey(block.Bytes)
	case "RSA PUBLIC KEY":
		pub, err = x509.ParsePKCS1PublicKey(block.Bytes)
	default:
		return false, fmt.Errorf("unsupported PEM type %q; expected PUBLIC KEY or RSA PUBLIC KEY", block.Type)
	}
	if err != nil {
		return false, fmt.Errorf("could not parse public key: %w", err)
	}
	switch k := pub.(type) {
	case *ecdsa.PublicKey:
		digest := sha256.Sum256(data)
		return ecdsa.VerifyASN1(k, digest[:], sig), nil
	case *rsa.PublicKey:
		digest := sha256.Sum256(data)
		return rsa.VerifyPKCS1v15(k, crypto.SHA256, digest[:], sig) == nil, nil
	case ed25519.PublicKey:
		return ed25519.Verify(k, data, sig), nil
	default:
		return false, fmt.Errorf("unsupported public key type %T", pub)
	}
}

func (e *envAdapter) ExportPublicKey(ref string) (string, string, error) {
	pub, err := e.loadPublicKey(ref)
	if err != nil {
		return "", "", err
	}
	der, err := x509.MarshalPKIXPublicKey(pub)
	if err != nil {
		return "", "", fmt.Errorf("could not marshal public key: %w", err)
	}
	block := &pem.Block{Type: "PUBLIC KEY", Bytes: der}
	return string(pem.EncodeToMemory(block)), "pem", nil
}

func (e *envAdapter) KeyAlgorithm(ref string) string {
	priv, err := e.loadPrivateKey(ref)
	if err != nil {
		return ""
	}
	if ecKey, ok := priv.(*ecdsa.PrivateKey); ok {
		return ecKey.Curve.Params().Name
	}
	if _, ok := priv.(ed25519.PrivateKey); ok {
		return "Ed25519"
	}
	return ""
}

func (e *envAdapter) Encrypt(ref string, plaintext []byte) ([]byte, error) {
	pub, err := e.loadPublicKey(ref)
	if err != nil {
		return nil, err
	}
	rsaKey, ok := pub.(*rsa.PublicKey)
	if !ok {
		return nil, errors.New("env backend only supports RSA for encryption")
	}
	return rsa.EncryptOAEP(sha256.New(), rand.Reader, rsaKey, plaintext, nil)
}

func (e *envAdapter) Decrypt(ref string, ciphertext []byte) ([]byte, error) {
	priv, err := e.loadPrivateKey(ref)
	if err != nil {
		return nil, err
	}
	rsaKey, ok := priv.(*rsa.PrivateKey)
	if !ok {
		return nil, errors.New("env backend only supports RSA for decryption")
	}
	return rsa.DecryptOAEP(sha256.New(), rand.Reader, rsaKey, ciphertext, nil)
}

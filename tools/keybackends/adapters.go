package keybackends

import (
	"errors"
	"fmt"

	"golang.org/x/crypto/ssh"

	"github.com/Samyoul/mcp-cypher-kit/tools/toolhelp"
)

// GPG algorithm label constants produced by gpgAlgorithmLabel.
const (
	gpgAlgoEd25519  = "ed25519"
	gpgAlgoECDSA256 = "ecdsa256"
	gpgAlgoECDSA384 = "ecdsa384"
	gpgAlgoECDSA521 = "ecdsa521"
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
	Type            string          `json:"type"`
	Ref             string          `json:"ref"`
	Description     string          `json:"description,omitempty"`
	Algorithm       string          `json:"algorithm,omitempty"` // e.g. rsa4096, ed25519, ssh-ed25519
	Expiry          string          `json:"expiry,omitempty"`    // RFC3339 date, or empty if no expiry
	Expired         bool            `json:"expired,omitempty"`
	AdvisoryWarning string          `json:"advisory_warning,omitempty"`
	GPG             *GPGAnnotations `json:"gpg,omitempty"`
	SSH             *SSHAnnotations `json:"ssh,omitempty"`
}

// AdvisoryWarningForAlgorithm returns the NSA Dec 2026 advisory warning for a
// key algorithm string as reported by the SSH agent, GPG, or Go crypto (curve
// names). Returns empty string for unaffected algorithms.
func AdvisoryWarningForAlgorithm(alg string) string {
	switch alg {
	case ssh.KeyAlgoED25519, gpgAlgoEd25519, toolhelp.CurveEd25519:
		return toolhelp.CurveAdvisoryWarning(toolhelp.CurveEd25519)
	case ssh.KeyAlgoECDSA256, gpgAlgoECDSA256, toolhelp.CurveP256:
		return toolhelp.CurveAdvisoryWarning(toolhelp.CurveP256)
	case ssh.KeyAlgoECDSA384, gpgAlgoECDSA384, toolhelp.CurveP384:
		return toolhelp.CurveAdvisoryWarning(toolhelp.CurveP384)
	case ssh.KeyAlgoECDSA521, gpgAlgoECDSA521, toolhelp.CurveP521:
		return toolhelp.CurveAdvisoryWarning(toolhelp.CurveP521)
	}
	return ""
}

// GPGAnnotations holds GPG-specific metadata for a discovered key.
type GPGAnnotations struct {
	DefaultKey    bool `json:"default_key,omitempty"`     // set as default-key in gpg.conf
	GitIdentity   bool `json:"git_identity,omitempty"`    // UID contains git config user.email
	GitSigningKey bool `json:"git_signing_key,omitempty"` // matches git config user.signingkey
}

// SSHAnnotations holds SSH-specific metadata for a discovered key.
type SSHAnnotations struct {
	IdentityFiles []string `json:"identity_files,omitempty"` // ~/.ssh/config IdentityFile paths that reference this key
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

// AlgorithmInspector is an optional extension of Adapter for key types that
// can report the specific algorithm of a key by its ref (e.g. "ssh-ed25519",
// "ecdsa-sha2-nistp256", "ed25519"). Returns empty string if unknown.
type AlgorithmInspector interface {
	KeyAlgorithm(ref string) string
}

// Exporter is an optional extension of Adapter for key types that can export
// their public key material in a format accepted by file_verify.
// format is "pgp" (PGP public key block) or "pem" (PKIX PEM PUBLIC KEY block).
type Exporter interface {
	ExportPublicKey(ref string) (pubkey string, format string, err error)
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

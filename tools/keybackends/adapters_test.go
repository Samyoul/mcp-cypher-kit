package keybackends

import (
	"strings"
	"testing"

	"golang.org/x/crypto/ssh"

	"github.com/Samyoul/mcp-cypher-kit/tools/toolhelp"
)

func TestAdvisoryWarningForAlgorithm_SSHWireTypes(t *testing.T) {
	tests := []struct {
		alg      string
		wantWarn bool
		desc     string
	}{
		{ssh.KeyAlgoED25519, true, "ssh-ed25519 is vulnerable"},
		{ssh.KeyAlgoECDSA256, true, "ecdsa-sha2-nistp256 is vulnerable"},
		{ssh.KeyAlgoECDSA384, true, "ecdsa-sha2-nistp384 is interim (soft note)"},
		{ssh.KeyAlgoECDSA521, true, "ecdsa-sha2-nistp521 is interim (soft note)"},
		{"ssh-rsa", false, "RSA is unaffected"},
		{"ssh-dss", false, "DSA is unaffected"},
		// FIDO2 security-key-backed types: underlying algorithm is vulnerable but
		// the wire type string differs -- documented false negatives.
		{"sk-ssh-ed25519@openssh.com", false, "FIDO2 Ed25519: false negative (wire type differs from ssh-ed25519)"},
		{"sk-ecdsa-sha2-nistp256@openssh.com", false, "FIDO2 P-256: false negative (wire type differs from ecdsa-sha2-nistp256)"},
		// Case sensitivity: SSH always sends lowercase but confirm uppercase doesn't accidentally match.
		{"SSH-ED25519", false, "uppercase SSH type must not match (exact switch)"},
		{"ECDSA-SHA2-NISTP256", false, "uppercase SSH type must not match (exact switch)"},
	}
	for _, tc := range tests {
		t.Run(tc.desc, func(t *testing.T) {
			got := AdvisoryWarningForAlgorithm(tc.alg)
			if tc.wantWarn && got == "" {
				t.Errorf("alg %q: expected warning, got empty", tc.alg)
			}
			if !tc.wantWarn && got != "" {
				t.Errorf("alg %q: expected empty (possible false positive), got %q", tc.alg, got)
			}
		})
	}
}

func TestAdvisoryWarningForAlgorithm_GPGLabels(t *testing.T) {
	tests := []struct {
		alg      string
		wantWarn bool
		desc     string
	}{
		{gpgAlgoEd25519, true, "gpg ed25519 is vulnerable"},
		{gpgAlgoECDSA256, true, "gpg ecdsa256 maps to P-256"},
		{gpgAlgoECDSA384, true, "gpg ecdsa384 is interim"},
		{gpgAlgoECDSA521, true, "gpg ecdsa521 is interim"},
		{"rsa4096", false, "RSA is unaffected"},
		{"dsa1024", false, "DSA is unaffected"},
		{"elgamal2048", false, "ElGamal is unaffected"},
		// Cross-format: canonical curve name "Ed25519" is a separate string from
		// the GPG label "ed25519", but AdvisoryWarningForAlgorithm handles both
		// (they are different cases in the same switch). "Ed25519" hits
		// toolhelp.CurveEd25519 and correctly produces a warning.
		{"Ed25519", true, "canonical curve name 'Ed25519' (toolhelp.CurveEd25519) also produces a warning"},
		{"ECDSA256", false, "uppercase GPG label must not match"},
	}
	for _, tc := range tests {
		t.Run(tc.desc, func(t *testing.T) {
			got := AdvisoryWarningForAlgorithm(tc.alg)
			if tc.wantWarn && got == "" {
				t.Errorf("gpg label %q: expected warning, got empty", tc.alg)
			}
			if !tc.wantWarn && got != "" {
				t.Errorf("gpg label %q: expected empty (possible false positive), got %q", tc.alg, got)
			}
		})
	}
}

func TestAdvisoryWarningForAlgorithm_CurveNames(t *testing.T) {
	// Go crypto curve names (from Curve.Params().Name) used by envAdapter.KeyAlgorithm.
	tests := []struct {
		alg      string
		wantWarn bool
		desc     string
	}{
		{toolhelp.CurveP256, true, "P-256 canonical name is vulnerable"},
		{toolhelp.CurveEd25519, true, "Ed25519 canonical name is vulnerable"},
		{toolhelp.CurveP384, true, "P-384 canonical name is interim"},
		{toolhelp.CurveP521, true, "P-521 canonical name is interim"},
		{"P-256K", false, "secp256k1 is NOT P-256 -- must not false-positive"},
		{"secp256r1", false, "OpenSSL alias for P-256 is not the Go canonical name"},
		{"prime256v1", false, "another OpenSSL alias"},
		{"", false, "empty string"},
	}
	for _, tc := range tests {
		t.Run(tc.desc, func(t *testing.T) {
			got := AdvisoryWarningForAlgorithm(tc.alg)
			if tc.wantWarn && got == "" {
				t.Errorf("curve name %q: expected warning, got empty", tc.alg)
			}
			if !tc.wantWarn && got != "" {
				t.Errorf("curve name %q: expected empty (possible false positive), got %q", tc.alg, got)
			}
		})
	}
}

func TestAdvisoryWarningForAlgorithm_TierCorrectness(t *testing.T) {
	// Strong-tier inputs must say "flagged"; soft-tier inputs must say "interim".
	strong := []string{
		ssh.KeyAlgoED25519, ssh.KeyAlgoECDSA256,
		gpgAlgoEd25519, gpgAlgoECDSA256,
		toolhelp.CurveP256, toolhelp.CurveEd25519,
	}
	for _, alg := range strong {
		got := AdvisoryWarningForAlgorithm(alg)
		if !strings.Contains(got, "flagged") {
			t.Errorf("alg %q should produce strong ('flagged') warning, got %q", alg, got)
		}
	}
	soft := []string{
		ssh.KeyAlgoECDSA384, ssh.KeyAlgoECDSA521,
		gpgAlgoECDSA384, gpgAlgoECDSA521,
		toolhelp.CurveP384, toolhelp.CurveP521,
	}
	for _, alg := range soft {
		got := AdvisoryWarningForAlgorithm(alg)
		if !strings.Contains(got, "interim") {
			t.Errorf("alg %q should produce soft ('interim') note, got %q", alg, got)
		}
	}
}

func TestAdvisoryWarningForAlgorithm_AllWarnMentionML(t *testing.T) {
	// Every warning (strong or soft) should mention ML-DSA/ML-KEM after the update.
	warnInputs := []string{
		ssh.KeyAlgoED25519, ssh.KeyAlgoECDSA256, ssh.KeyAlgoECDSA384, ssh.KeyAlgoECDSA521,
		gpgAlgoEd25519, gpgAlgoECDSA256, gpgAlgoECDSA384, gpgAlgoECDSA521,
		toolhelp.CurveP256, toolhelp.CurveEd25519, toolhelp.CurveP384, toolhelp.CurveP521,
	}
	for _, alg := range warnInputs {
		got := AdvisoryWarningForAlgorithm(alg)
		if !strings.Contains(got, "ML-") {
			t.Errorf("alg %q warning should mention ML-DSA/ML-KEM, got %q", alg, got)
		}
	}
}

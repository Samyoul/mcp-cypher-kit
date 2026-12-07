package web

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/sha1"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"encoding/pem"
	"fmt"
	"net"
	"net/url"
	"strings"
	"time"
)

// InspectCerts parses or fetches TLS certificates described by input (a PEM
// string, hostname:port, or URL) and returns a description map for each cert.
func InspectCerts(input string) ([]map[string]any, error) {
	input = strings.TrimSpace(input)

	var certs []*x509.Certificate

	if strings.Contains(input, "-----BEGIN") {
		parsed, err := parsePEMCerts(input)
		if err != nil {
			return nil, fmt.Errorf("failed to parse PEM: %v", err)
		}
		certs = parsed
	} else {
		addr := input
		if strings.Contains(addr, "://") {
			u, err := url.Parse(addr)
			if err != nil {
				return nil, fmt.Errorf("invalid URL: %v", err)
			}
			addr = u.Host
			if addr == "" {
				return nil, fmt.Errorf("could not extract host from URL")
			}
		}
		if !strings.Contains(addr, ":") {
			addr = addr + ":443"
		}
		fetched, err := fetchTLSCerts(addr)
		if err != nil {
			return nil, fmt.Errorf("failed to fetch TLS certificate from %s: %v", addr, err)
		}
		certs = fetched
	}

	if len(certs) == 0 {
		return nil, fmt.Errorf("no certificates found")
	}

	results := make([]map[string]any, 0, len(certs))
	for _, cert := range certs {
		results = append(results, describeCert(cert))
	}
	return results, nil
}

func marshalPublicKey(raw any) (string, error) {
	der, err := x509.MarshalPKIXPublicKey(raw)
	if err != nil {
		return "", fmt.Errorf("unsupported key type %T: %w", raw, err)
	}
	var buf bytes.Buffer
	if err := pem.Encode(&buf, &pem.Block{Type: "PUBLIC KEY", Bytes: der}); err != nil {
		return "", err
	}
	return buf.String(), nil
}

func hashBytes(b []byte, algorithm string) []byte {
	switch algorithm {
	case "sha1":
		d := sha1.Sum(b)
		return d[:]
	case "sha256":
		d := sha256.Sum256(b)
		return d[:]
	default:
		return nil
	}
}

func parsePEMCerts(pemStr string) ([]*x509.Certificate, error) {
	var certs []*x509.Certificate
	rest := []byte(pemStr)
	for {
		var block *pem.Block
		block, rest = pem.Decode(rest)
		if block == nil {
			break
		}
		if block.Type != "CERTIFICATE" {
			continue
		}
		cert, err := x509.ParseCertificate(block.Bytes)
		if err != nil {
			return nil, fmt.Errorf("failed to parse certificate: %w", err)
		}
		certs = append(certs, cert)
	}
	return certs, nil
}

func fetchTLSCerts(addr string) ([]*x509.Certificate, error) {
	host, _, err := net.SplitHostPort(addr)
	if err != nil {
		return nil, fmt.Errorf("invalid address: %w", err)
	}
	conn, err := tls.Dial("tcp", addr, &tls.Config{
		ServerName:         host,
		InsecureSkipVerify: true, //nolint:gosec // intentional: inspect invalid certs
	})
	if err != nil {
		return nil, err
	}
	defer conn.Close()
	return conn.ConnectionState().PeerCertificates, nil
}

func describeCert(cert *x509.Certificate) map[string]any {
	now := time.Now()
	expired := now.After(cert.NotAfter)

	var expiresIn string
	if expired {
		expiresIn = fmt.Sprintf("expired %s ago", time.Since(cert.NotAfter).Round(time.Hour*24).String())
	} else {
		expiresIn = time.Until(cert.NotAfter).Round(time.Hour * 24).String()
	}

	fingerprintSHA1 := colonSeparated(hex.EncodeToString(hashBytes(cert.Raw, "sha1")))
	fingerprintSHA256 := colonSeparated(hex.EncodeToString(hashBytes(cert.Raw, "sha256")))

	keyUsages := keyUsageStrings(cert.KeyUsage)
	extKeyUsages := extKeyUsageStrings(cert.ExtKeyUsage)

	pubKeyInfo, pubKeyPEM := describePublicKey(cert)

	result := map[string]any{
		"subject":             cert.Subject.String(),
		"issuer":              cert.Issuer.String(),
		"serial":              colonSeparated(fmt.Sprintf("%x", cert.SerialNumber)),
		"not_before":          cert.NotBefore.UTC().Format(time.RFC3339),
		"not_after":           cert.NotAfter.UTC().Format(time.RFC3339),
		"expired":             expired,
		"expires_in":          expiresIn,
		"sans":                cert.DNSNames,
		"ip_sans":             ipStrings(cert),
		"key_usage":           keyUsages,
		"ext_key_usage":       extKeyUsages,
		"public_key":          pubKeyInfo,
		"public_key_pem":      pubKeyPEM,
		"is_ca":               cert.IsCA,
		"signature_algorithm": cert.SignatureAlgorithm.String(),
		"fingerprint_sha1":    fingerprintSHA1,
		"fingerprint_sha256":  fingerprintSHA256,
	}
	if w := certAdvisoryWarning(cert); w != "" {
		result["advisory_warning"] = w
	}
	return result
}

func describePublicKey(cert *x509.Certificate) (map[string]any, string) {
	info := map[string]any{}

	switch cert.PublicKeyAlgorithm {
	case x509.ECDSA:
		info["algorithm"] = "ECDSA"
		if key, ok := cert.PublicKey.(*ecdsa.PublicKey); ok {
			info["curve"] = key.Curve.Params().Name
		}
	case x509.RSA:
		info["algorithm"] = "RSA"
	case x509.Ed25519:
		info["algorithm"] = "Ed25519"
	default:
		info["algorithm"] = cert.PublicKeyAlgorithm.String()
	}

	pemStr, _ := marshalPublicKey(cert.PublicKey)
	return info, pemStr
}

func certAdvisoryWarning(cert *x509.Certificate) string {
	switch cert.PublicKeyAlgorithm {
	case x509.ECDSA:
		if key, ok := cert.PublicKey.(*ecdsa.PublicKey); ok {
			switch key.Curve.Params().Name {
			case "P-256":
				return "P-256 is flagged as likely weakened per NSA Dec 2026 advisory; consider migrating to P-384 or P-521"
			case "P-384", "P-521":
				return key.Curve.Params().Name + " is accepted as an interim measure per NSA Dec 2026 advisory; long-term destination is post-quantum cryptography"
			}
		}
	case x509.Ed25519:
		return "Ed25519 is flagged as likely weakened per NSA Dec 2026 advisory; consider migrating to ECDSA P-384 or P-521"
	}
	return ""
}

func colonSeparated(s string) string {
	var buf bytes.Buffer
	for i, c := range s {
		if i > 0 && i%2 == 0 {
			buf.WriteByte(':')
		}
		buf.WriteRune(c)
	}
	return buf.String()
}

func ipStrings(cert *x509.Certificate) []string {
	ips := make([]string, 0, len(cert.IPAddresses))
	for _, ip := range cert.IPAddresses {
		ips = append(ips, ip.String())
	}
	return ips
}

func keyUsageStrings(ku x509.KeyUsage) []string {
	var out []string
	flags := []struct {
		flag x509.KeyUsage
		name string
	}{
		{x509.KeyUsageDigitalSignature, "DigitalSignature"},
		{x509.KeyUsageContentCommitment, "ContentCommitment"},
		{x509.KeyUsageKeyEncipherment, "KeyEncipherment"},
		{x509.KeyUsageDataEncipherment, "DataEncipherment"},
		{x509.KeyUsageKeyAgreement, "KeyAgreement"},
		{x509.KeyUsageCertSign, "CertSign"},
		{x509.KeyUsageCRLSign, "CRLSign"},
		{x509.KeyUsageEncipherOnly, "EncipherOnly"},
		{x509.KeyUsageDecipherOnly, "DecipherOnly"},
	}
	for _, f := range flags {
		if ku&f.flag != 0 {
			out = append(out, f.name)
		}
	}
	return out
}

func extKeyUsageStrings(ekus []x509.ExtKeyUsage) []string {
	names := map[x509.ExtKeyUsage]string{
		x509.ExtKeyUsageServerAuth:      "ServerAuth",
		x509.ExtKeyUsageClientAuth:      "ClientAuth",
		x509.ExtKeyUsageCodeSigning:     "CodeSigning",
		x509.ExtKeyUsageEmailProtection: "EmailProtection",
		x509.ExtKeyUsageTimeStamping:    "TimeStamping",
		x509.ExtKeyUsageOCSPSigning:     "OCSPSigning",
	}
	var out []string
	for _, eku := range ekus {
		if name, ok := names[eku]; ok {
			out = append(out, name)
		}
	}
	return out
}

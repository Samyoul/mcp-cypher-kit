package web

import (
	"bytes"
	"context"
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

	"github.com/Samyoul/mcp-cypher-kit/tools/toolhelp"
	"github.com/modelcontextprotocol/go-sdk/mcp"
)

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

type certInspectArgs struct {
	Cert string `json:"cert" jsonschema:"PEM-encoded certificate, hostname:port, or full URL (https://example.com) to fetch the live TLS certificate"`
}

func handleCertInspect(_ context.Context, _ *mcp.CallToolRequest, args certInspectArgs) (*mcp.CallToolResult, any, error) {
	input := strings.TrimSpace(args.Cert)

	var certs []*x509.Certificate

	if strings.Contains(input, "-----BEGIN") {
		// PEM input -- may contain a chain
		parsed, err := parsePEMCerts(input)
		if err != nil {
			return toolhelp.ErrResult(fmt.Sprintf("failed to parse PEM: %v", err))
		}
		certs = parsed
	} else {
		addr := input
		if strings.Contains(addr, "://") {
			u, err := url.Parse(addr)
			if err != nil {
				return toolhelp.ErrResult(fmt.Sprintf("invalid URL: %v", err))
			}
			addr = u.Host
			if addr == "" {
				return toolhelp.ErrResult("could not extract host from URL")
			}
		}
		// ensure port is present
		if !strings.Contains(addr, ":") {
			addr = addr + ":443"
		}
		fetched, err := fetchTLSCerts(addr)
		if err != nil {
			return toolhelp.ErrResult(fmt.Sprintf("failed to fetch TLS certificate from %s: %v", addr, err))
		}
		certs = fetched
	}

	if len(certs) == 0 {
		return toolhelp.ErrResult("no certificates found")
	}

	results := make([]map[string]any, 0, len(certs))
	for _, cert := range certs {
		results = append(results, describeCert(cert))
	}

	if len(results) == 1 {
		return toolhelp.TextResult(results[0])
	}
	return toolhelp.TextResult(map[string]any{
		"certificates": results,
		"chain_length": len(results),
	})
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
		InsecureSkipVerify: true, // intentional: we want to inspect even invalid certs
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

	return result
}

func describePublicKey(cert *x509.Certificate) (map[string]any, string) {
	info := map[string]any{}

	switch cert.PublicKeyAlgorithm {
	case x509.ECDSA:
		info["algorithm"] = "ECDSA"
	case x509.RSA:
		info["algorithm"] = "RSA"
	case x509.Ed25519:
		info["algorithm"] = "Ed25519"
	default:
		info["algorithm"] = cert.PublicKeyAlgorithm.String()
	}

	pemStr, _ := toolhelp.MarshalPublicKey(cert.PublicKey)
	return info, pemStr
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

func registerCert(s *mcp.Server) {
	mcp.AddTool(s, &mcp.Tool{
		Name:        "cert_inspect",
		Description: "Decode and inspect an X.509 certificate. Accepts a PEM-encoded certificate, a hostname:port, or a full URL (e.g. https://example.com/path) to fetch the live TLS certificate. Returns subject, issuer, SANs, key usage, expiry, and public key.",
	}, handleCertInspect)
}

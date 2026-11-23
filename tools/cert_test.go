package tools

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"math/big"
	"net"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/modelcontextprotocol/go-sdk/mcp"
)

// rawJSONCertPEM is a static self-signed certificate (valid 2020-2124) serialised
// as a raw JSON object for end-to-end MCP deserialisation testing.
var rawJSONCertPEM = json.RawMessage(`{
	"cert": "-----BEGIN CERTIFICATE-----\nMIIBcjCCARegAwIBAgIBKjAKBggqhkjOPQQDAjAdMRswGQYDVQQDExJzdGF0aWMu\nZXhhbXBsZS5jb20wIBcNMjAwMTAxMDAwMDAwWhgPMjEyNDAxMDEwMDAwMDBaMB0x\nGzAZBgNVBAMTEnN0YXRpYy5leGFtcGxlLmNvbTBZMBMGByqGSM49AgEGCCqGSM49\nAwEHA0IABIyuRvKW4Y8iXKirpTdGCNOQwvIpOctwVCgm9Ds+fqYvrccGV0UjVQiu\ndtA/z2gtBuGDH9TWASVvxOBeprzQc1ujRjBEMA4GA1UdDwEB/wQEAwIHgDATBgNV\nHSUEDDAKBggrBgEFBQcDATAdBgNVHREEFjAUghJzdGF0aWMuZXhhbXBsZS5jb20w\nCgYIKoZIzj0EAwIDSQAwRgIhAJ9OLX9jqTj2mdDctpCxxWYwIPYRylg4xfcwn1Sv\n2cSyAiEA+0Vvc1b3HI1d/CEMDTIClHokYTG07vCNyK5n9cw6D8Y=\n-----END CERTIFICATE-----\n"
}`)

// makeTestCert generates a self-signed ECDSA certificate for testing.
func makeTestCert(t *testing.T) (*x509.Certificate, string) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("generateKey: %v", err)
	}
	template := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "test.example.com"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(24 * time.Hour),
		DNSNames:     []string{"test.example.com", "www.test.example.com"},
		IPAddresses:  []net.IP{net.ParseIP("127.0.0.1")},
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	if err != nil {
		t.Fatalf("createCertificate: %v", err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatalf("parseCertificate: %v", err)
	}
	return cert, string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}))
}

// makeExpiredCert generates a self-signed certificate with NotAfter in the past.
func makeExpiredCert(t *testing.T) (*x509.Certificate, string) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("generateKey: %v", err)
	}
	template := &x509.Certificate{
		SerialNumber: big.NewInt(2),
		Subject:      pkix.Name{CommonName: "expired.example.com"},
		NotBefore:    time.Now().Add(-48 * time.Hour),
		NotAfter:     time.Now().Add(-time.Hour),
	}
	der, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	if err != nil {
		t.Fatalf("createCertificate: %v", err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatalf("parseCertificate: %v", err)
	}
	return cert, string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}))
}

// --- colonSeparated ---

func TestColonSeparated(t *testing.T) {
	tests := []struct {
		input string
		want  string
	}{
		{"deadbeef", "de:ad:be:ef"},
		{"ab", "ab"},
		{"abcd", "ab:cd"},
		{"", ""},
		{"a", "a"},
	}
	for _, tt := range tests {
		got := colonSeparated(tt.input)
		if got != tt.want {
			t.Errorf("colonSeparated(%q) = %q, want %q", tt.input, got, tt.want)
		}
	}
}

func TestColonSeparated_SHA256Fingerprint(t *testing.T) {
	// SHA-256 produces 32 bytes = 64 hex chars; colon-separated gives 32 two-char parts
	raw := make([]byte, 32)
	hexStr := hex.EncodeToString(raw)
	result := colonSeparated(hexStr)
	parts := strings.Split(result, ":")
	if len(parts) != 32 {
		t.Errorf("expected 32 colon-separated parts for SHA-256, got %d", len(parts))
	}
	for _, p := range parts {
		if len(p) != 2 {
			t.Errorf("each part should be 2 chars, got %q", p)
		}
	}
}

// --- parsePEMCerts ---

func TestParsePEMCerts_ValidSingle(t *testing.T) {
	_, pemStr := makeTestCert(t)
	certs, err := parsePEMCerts(pemStr)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if len(certs) != 1 {
		t.Fatalf("expected 1 cert, got %d", len(certs))
	}
}

func TestParsePEMCerts_Chain(t *testing.T) {
	_, pem1 := makeTestCert(t)
	_, pem2 := makeTestCert(t)
	certs, err := parsePEMCerts(pem1 + pem2)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if len(certs) != 2 {
		t.Fatalf("expected 2 certs, got %d", len(certs))
	}
}

func TestParsePEMCerts_Empty(t *testing.T) {
	certs, err := parsePEMCerts("")
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if len(certs) != 0 {
		t.Fatalf("expected 0 certs, got %d", len(certs))
	}
}

func TestParsePEMCerts_NonCertBlockSkipped(t *testing.T) {
	block := string(pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: []byte("not a cert")}))
	certs, err := parsePEMCerts(block)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if len(certs) != 0 {
		t.Fatalf("expected 0 certs (non-cert block skipped), got %d", len(certs))
	}
}

func TestParsePEMCerts_InvalidDER(t *testing.T) {
	block := string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: []byte("not valid DER")}))
	_, err := parsePEMCerts(block)
	if err == nil {
		t.Fatal("expected error for invalid DER, got nil")
	}
}

// --- keyUsageStrings ---

func TestKeyUsageStrings_None(t *testing.T) {
	got := keyUsageStrings(0)
	if len(got) != 0 {
		t.Errorf("expected empty slice, got %v", got)
	}
}

func TestKeyUsageStrings_Single(t *testing.T) {
	got := keyUsageStrings(x509.KeyUsageDigitalSignature)
	if len(got) != 1 || got[0] != "DigitalSignature" {
		t.Errorf("expected [DigitalSignature], got %v", got)
	}
}

func TestKeyUsageStrings_Multiple(t *testing.T) {
	got := keyUsageStrings(x509.KeyUsageDigitalSignature | x509.KeyUsageCertSign)
	if len(got) != 2 {
		t.Fatalf("expected 2 entries, got %v", got)
	}
	if got[0] != "DigitalSignature" || got[1] != "CertSign" {
		t.Errorf("unexpected values: %v", got)
	}
}

// --- extKeyUsageStrings ---

func TestExtKeyUsageStrings_Empty(t *testing.T) {
	got := extKeyUsageStrings(nil)
	if len(got) != 0 {
		t.Errorf("expected empty slice, got %v", got)
	}
}

func TestExtKeyUsageStrings_Known(t *testing.T) {
	got := extKeyUsageStrings([]x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth, x509.ExtKeyUsageClientAuth})
	if len(got) != 2 {
		t.Fatalf("expected 2 entries, got %v", got)
	}
	if got[0] != "ServerAuth" || got[1] != "ClientAuth" {
		t.Errorf("unexpected values: %v", got)
	}
}

func TestExtKeyUsageStrings_UnknownSkipped(t *testing.T) {
	// ExtKeyUsageAny (0) is not in the named map so it should be omitted
	got := extKeyUsageStrings([]x509.ExtKeyUsage{x509.ExtKeyUsageAny})
	if len(got) != 0 {
		t.Errorf("expected unknown ext key usage to be skipped, got %v", got)
	}
}

// --- ipStrings ---

func TestIPStrings_Empty(t *testing.T) {
	cert := &x509.Certificate{}
	got := ipStrings(cert)
	if len(got) != 0 {
		t.Errorf("expected empty, got %v", got)
	}
}

func TestIPStrings_WithIPs(t *testing.T) {
	cert := &x509.Certificate{
		IPAddresses: []net.IP{net.ParseIP("192.168.1.1"), net.ParseIP("::1")},
	}
	got := ipStrings(cert)
	if len(got) != 2 {
		t.Fatalf("expected 2 IPs, got %v", got)
	}
	if got[0] != "192.168.1.1" {
		t.Errorf("expected 192.168.1.1, got %q", got[0])
	}
}

// --- describeCert ---

func TestDescribeCert_Keys(t *testing.T) {
	cert, _ := makeTestCert(t)
	result := describeCert(cert)
	required := []string{
		"subject", "issuer", "serial", "not_before", "not_after",
		"expired", "expires_in", "sans", "ip_sans", "key_usage",
		"ext_key_usage", "public_key", "public_key_pem", "is_ca",
		"signature_algorithm", "fingerprint_sha1", "fingerprint_sha256",
	}
	for _, k := range required {
		if _, ok := result[k]; !ok {
			t.Errorf("missing key %q in describeCert output", k)
		}
	}
}

func TestDescribeCert_NotExpired(t *testing.T) {
	cert, _ := makeTestCert(t)
	result := describeCert(cert)
	if result["expired"].(bool) {
		t.Error("expected expired=false for a valid cert")
	}
}

func TestDescribeCert_Expired(t *testing.T) {
	cert, _ := makeExpiredCert(t)
	result := describeCert(cert)
	if !result["expired"].(bool) {
		t.Error("expected expired=true for an expired cert")
	}
	if !strings.Contains(result["expires_in"].(string), "ago") {
		t.Errorf("expected 'ago' in expires_in for expired cert, got %q", result["expires_in"])
	}
}

func TestDescribeCert_Fingerprints(t *testing.T) {
	cert, _ := makeTestCert(t)
	result := describeCert(cert)
	sha1fp := result["fingerprint_sha1"].(string)
	sha256fp := result["fingerprint_sha256"].(string)
	// SHA-1: 20 bytes = 20 colon-separated parts
	if len(strings.Split(sha1fp, ":")) != 20 {
		t.Errorf("SHA-1 fingerprint should have 20 colon-separated parts, got %q", sha1fp)
	}
	// SHA-256: 32 bytes = 32 colon-separated parts
	if len(strings.Split(sha256fp, ":")) != 32 {
		t.Errorf("SHA-256 fingerprint should have 32 colon-separated parts, got %q", sha256fp)
	}
}

func TestDescribeCert_SANs(t *testing.T) {
	cert, _ := makeTestCert(t)
	result := describeCert(cert)
	sans := result["sans"].([]string)
	if len(sans) != 2 {
		t.Fatalf("expected 2 SANs, got %v", sans)
	}
}

// --- handleCertInspect ---

func TestHandleCertInspect_ValidPEM(t *testing.T) {
	_, pemStr := makeTestCert(t)
	result, _, err := handleCertInspect(context.Background(), nil, certInspectArgs{Cert: pemStr})
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if result.IsError {
		t.Fatal("expected no error result")
	}
	text := result.Content[0].(*mcp.TextContent).Text
	if !strings.Contains(text, "subject") {
		t.Errorf("expected 'subject' in output, got: %s", text)
	}
}

func TestHandleCertInspect_Chain(t *testing.T) {
	_, pem1 := makeTestCert(t)
	_, pem2 := makeTestCert(t)
	result, _, err := handleCertInspect(context.Background(), nil, certInspectArgs{Cert: pem1 + pem2})
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if result.IsError {
		t.Fatal("expected no error result")
	}
	text := result.Content[0].(*mcp.TextContent).Text
	if !strings.Contains(text, "chain_length") {
		t.Errorf("expected 'chain_length' in output for chain, got: %s", text)
	}
}

func TestHandleCertInspect_InvalidDER(t *testing.T) {
	invalidPEM := string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: []byte("not valid DER")}))
	result, _, err := handleCertInspect(context.Background(), nil, certInspectArgs{Cert: invalidPEM})
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if !result.IsError {
		t.Error("expected error result for invalid certificate DER")
	}
}

func TestHandleCertInspect_NoCerts(t *testing.T) {
	noCertPEM := string(pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: []byte("data")}))
	result, _, err := handleCertInspect(context.Background(), nil, certInspectArgs{Cert: noCertPEM})
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if !result.IsError {
		t.Error("expected error result when no CERTIFICATE blocks found")
	}
}

func TestHandleCertInspect_URL(t *testing.T) {
	srv := httptest.NewTLSServer(nil)
	t.Cleanup(srv.Close)

	result, _, err := handleCertInspect(context.Background(), nil, certInspectArgs{Cert: srv.URL})
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if result.IsError {
		t.Fatalf("unexpected error result: %s", result.Content[0].(*mcp.TextContent).Text)
	}
	var out map[string]any
	if err := json.Unmarshal([]byte(result.Content[0].(*mcp.TextContent).Text), &out); err != nil {
		t.Fatalf("unmarshal: %v", err)
	}
	if _, ok := out["subject"]; !ok {
		t.Errorf("expected 'subject' in output, got: %v", out)
	}
}

func TestHandleCertInspect_URLWithPath(t *testing.T) {
	srv := httptest.NewTLSServer(nil)
	t.Cleanup(srv.Close)

	// URL with a path component -- host should still be extracted correctly
	result, _, err := handleCertInspect(context.Background(), nil, certInspectArgs{Cert: srv.URL + "/some/path?q=1"})
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if result.IsError {
		t.Fatalf("unexpected error result: %s", result.Content[0].(*mcp.TextContent).Text)
	}
	var out map[string]any
	if err := json.Unmarshal([]byte(result.Content[0].(*mcp.TextContent).Text), &out); err != nil {
		t.Fatalf("unmarshal: %v", err)
	}
	if _, ok := out["subject"]; !ok {
		t.Errorf("expected 'subject' in output, got: %v", out)
	}
}

func TestHandleCertInspect_URLEmptyHost(t *testing.T) {
	// file:///path parses fine but yields an empty Host
	result, _, err := handleCertInspect(context.Background(), nil, certInspectArgs{Cert: "file:///etc/hosts"})
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if !result.IsError {
		t.Error("expected error result for URL with no host")
	}
}

func TestCertInspect_E2E_RawJSON(t *testing.T) {
	cs := newTestServer(t)

	res, err := cs.CallTool(context.Background(), &mcp.CallToolParams{
		Name:      "cert_inspect",
		Arguments: rawJSONCertPEM,
	})
	if err != nil {
		t.Fatalf("CallTool: %v", err)
	}
	if res.IsError {
		t.Fatalf("tool error: %s", res.Content[0].(*mcp.TextContent).Text)
	}
	var out map[string]any
	if err := json.Unmarshal([]byte(res.Content[0].(*mcp.TextContent).Text), &out); err != nil {
		t.Fatalf("unmarshal: %v", err)
	}
	if _, ok := out["subject"]; !ok {
		t.Errorf("expected 'subject' in output, got keys: %v", out)
	}
	if out["expired"] != false {
		t.Errorf("expected expired=false, got %v", out["expired"])
	}
	if out["subject"] != "CN=static.example.com" {
		t.Errorf("unexpected subject: %v", out["subject"])
	}
}

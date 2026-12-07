package toolhelp

import (
	"bytes"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"fmt"

	"github.com/modelcontextprotocol/go-sdk/mcp"
)

func TextResult(v any) (*mcp.CallToolResult, any, error) {
	b, err := json.MarshalIndent(v, "", "  ")
	if err != nil {
		return ErrResult(fmt.Sprintf("failed to marshal result: %v", err))
	}
	return &mcp.CallToolResult{
		Content: []mcp.Content{&mcp.TextContent{Text: string(b)}},
	}, nil, nil
}

func ErrResult(msg string) (*mcp.CallToolResult, any, error) {
	return &mcp.CallToolResult{
		IsError: true,
		Content: []mcp.Content{&mcp.TextContent{Text: msg}},
	}, nil, nil
}

func MarshalPublicKey(raw any) (string, error) {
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

func DecodeData(data, encoding string) ([]byte, error) {
	switch encoding {
	case "hex":
		return hex.DecodeString(data)
	case "base64":
		return base64.StdEncoding.DecodeString(data)
	case "":
		return []byte(data), nil
	default:
		return nil, fmt.Errorf("unknown encoding %q: use hex, base64, or omit for UTF-8", encoding)
	}
}

func EncodeData(b []byte, encoding string) (string, error) {
	switch encoding {
	case "hex":
		return hex.EncodeToString(b), nil
	case "base64":
		return base64.StdEncoding.EncodeToString(b), nil
	case "":
		return string(b), nil
	default:
		return "", fmt.Errorf("unknown encoding %q: use hex, base64, or omit for raw string", encoding)
	}
}

// Canonical curve name constants used by CurveAdvisoryWarning and its callers.
const (
	CurveP256    = "P-256"
	CurveP384    = "P-384"
	CurveP521    = "P-521"
	CurveEd25519 = "Ed25519"
	CurveX25519  = "X25519"
)

// CurveAdvisoryWarning returns the NSA Dec 2026 advisory warning for a
// canonical curve name. Use the Curve* constants as input.
// Returns empty string for unaffected curves.
func CurveAdvisoryWarning(curve string) string {
	switch curve {
	case CurveP256:
		return CurveP256 + " is flagged as likely weakened per NSA Dec 2026 advisory; migrate to P-384/P-521 or use a hybrid pairing with ML-DSA/ML-KEM"
	case CurveEd25519, CurveX25519:
		return curve + " is flagged as likely weakened per NSA Dec 2026 advisory; migrate to ECDSA P-384/P-521 or use a hybrid pairing with ML-DSA/ML-KEM"
	case CurveP384, CurveP521:
		return curve + " is accepted as an interim measure per NSA Dec 2026 advisory; consider a hybrid pairing with ML-DSA/ML-KEM or migrating to pure post-quantum"
	}
	return ""
}

package tools

import (
	"context"

	"github.com/Samyoul/mcp-cypher-kit/tools/toolhelp"
	"github.com/Samyoul/mcp-cypher-kit/tools/web"
	"github.com/modelcontextprotocol/go-sdk/mcp"
)

// --- cert_inspect ---

type certInspectArgs struct {
	Cert string `json:"cert" jsonschema:"PEM-encoded certificate or chain, hostname:port, or URL to fetch TLS certificate from"`
}

func handleCertInspect(_ context.Context, _ *mcp.CallToolRequest, args certInspectArgs) (*mcp.CallToolResult, any, error) {
	certs, err := web.InspectCerts(args.Cert)
	if err != nil {
		return toolhelp.ErrResult(err.Error())
	}
	if len(certs) == 1 {
		return toolhelp.TextResult(certs[0])
	}
	return toolhelp.TextResult(map[string]any{
		"chain_length": len(certs),
		"certs":        certs,
	})
}

func registerCert(s *mcp.Server) {
	mcp.AddTool(s, &mcp.Tool{
		Name:        "cert_inspect",
		Description: "Inspect X.509 certificates from a PEM string, hostname:port, or URL. Returns subject, issuer, SANs, key usage, fingerprints, and expiry information. For a certificate chain, returns all certs with chain_length.",
	}, handleCertInspect)
}

// --- jwks_fetch ---

type jwksFetchArgs struct {
	URL string `json:"url" jsonschema:"JWKS endpoint URL to fetch"`
}

func handleJWKSFetch(ctx context.Context, _ *mcp.CallToolRequest, args jwksFetchArgs) (*mcp.CallToolResult, any, error) {
	keys, err := web.FetchKeys(ctx, args.URL)
	if err != nil {
		return toolhelp.ErrResult(err.Error())
	}
	return toolhelp.TextResult(map[string]any{
		"key_count": len(keys),
		"keys":      keys,
	})
}

func registerJWKS(s *mcp.Server) {
	mcp.AddTool(s, &mcp.Tool{
		Name:        "jwks_fetch",
		Description: "Fetch a JWKS endpoint and return the public keys with their metadata and PEM-encoded public key material.",
	}, handleJWKSFetch)
}

// --- jwt_decode / jwt_verify ---

type jwtDecodeArgs struct {
	Token string `json:"token" jsonschema:"JWT token string to decode (signature is not verified)"`
}

func handleJWTDecode(_ context.Context, _ *mcp.CallToolRequest, args jwtDecodeArgs) (*mcp.CallToolResult, any, error) {
	result, err := web.DecodeToken(args.Token)
	if err != nil {
		return toolhelp.ErrResult(err.Error())
	}
	return toolhelp.TextResult(result)
}

type jwtVerifyArgs struct {
	Token        string `json:"token"                    jsonschema:"JWT token string to verify"`
	JWKSUrl      string `json:"jwks_url,omitempty"       jsonschema:"JWKS endpoint URL; provide this or public_key_pem, not both"`
	PublicKeyPEM string `json:"public_key_pem,omitempty" jsonschema:"PEM-encoded public key; provide this or jwks_url, not both"`
	Issuer       string `json:"issuer,omitempty"         jsonschema:"expected issuer (iss claim); omit to skip issuer check"`
}

func handleJWTVerify(ctx context.Context, _ *mcp.CallToolRequest, args jwtVerifyArgs) (*mcp.CallToolResult, any, error) {
	if args.JWKSUrl == "" && args.PublicKeyPEM == "" {
		return toolhelp.ErrResult("provide either jwks_url or public_key_pem")
	}
	if args.JWKSUrl != "" && args.PublicKeyPEM != "" {
		return toolhelp.ErrResult("provide only one of jwks_url or public_key_pem, not both")
	}
	result, err := web.VerifyToken(ctx, args.Token, args.JWKSUrl, args.PublicKeyPEM, args.Issuer)
	if err != nil {
		return toolhelp.ErrResult(err.Error())
	}
	return toolhelp.TextResult(result)
}

func registerJWT(s *mcp.Server) {
	mcp.AddTool(s, &mcp.Tool{
		Name:        "jwt_decode",
		Description: "Decode a JWT and return its header and payload with human-readable timestamps. The signature is NOT verified — use jwt_verify for verification.",
	}, handleJWTDecode)
	mcp.AddTool(s, &mcp.Tool{
		Name:        "jwt_verify",
		Description: "Verify a JWT signature using a JWKS endpoint or a PEM-encoded public key. Returns valid=true with claims on success, or valid=false with an error message on failure. Hard errors (unreachable JWKS, bad PEM) are returned as tool errors.",
	}, handleJWTVerify)
}

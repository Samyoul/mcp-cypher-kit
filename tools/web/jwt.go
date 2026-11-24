package web

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"strings"
	"time"

	"github.com/Samyoul/mcp-cypher-kit/tools/toolhelp"
	"github.com/lestrrat-go/jwx/v3/jwa"
	"github.com/lestrrat-go/jwx/v3/jwk"
	"github.com/lestrrat-go/jwx/v3/jwt"
	"github.com/modelcontextprotocol/go-sdk/mcp"
)

// jwt_decode ----------------------------------------------------------------

type jwtDecodeArgs struct {
	Token string `json:"token" jsonschema:"the raw JWT string to decode"`
}

func handleJWTDecode(_ context.Context, _ *mcp.CallToolRequest, args jwtDecodeArgs) (*mcp.CallToolResult, any, error) {
	parts := strings.Split(strings.TrimSpace(args.Token), ".")
	if len(parts) != 3 {
		return toolhelp.ErrResult("invalid JWT: expected 3 dot-separated parts")
	}

	headerBytes, err := base64.RawURLEncoding.DecodeString(parts[0])
	if err != nil {
		return toolhelp.ErrResult(fmt.Sprintf("invalid JWT header encoding: %v", err))
	}
	payloadBytes, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		return toolhelp.ErrResult(fmt.Sprintf("invalid JWT payload encoding: %v", err))
	}

	var header map[string]any
	var payload map[string]any

	if err := json.Unmarshal(headerBytes, &header); err != nil {
		return toolhelp.ErrResult(fmt.Sprintf("invalid JWT header JSON: %v", err))
	}
	if err := json.Unmarshal(payloadBytes, &payload); err != nil {
		return toolhelp.ErrResult(fmt.Sprintf("invalid JWT payload JSON: %v", err))
	}

	now := time.Now()

	if iat, ok := payload["iat"].(float64); ok {
		payload["iat_human"] = time.Unix(int64(iat), 0).UTC().Format(time.RFC3339)
	}
	if nbf, ok := payload["nbf"].(float64); ok {
		payload["nbf_human"] = time.Unix(int64(nbf), 0).UTC().Format(time.RFC3339)
	}
	if exp, ok := payload["exp"].(float64); ok {
		expTime := time.Unix(int64(exp), 0).UTC()
		payload["exp_human"] = expTime.Format(time.RFC3339)
		if now.After(expTime) {
			payload["expired"] = true
			payload["expires_in"] = "expired"
		} else {
			payload["expired"] = false
			payload["expires_in"] = time.Until(expTime).Round(time.Second).String()
		}
	}

	result := map[string]any{
		"header":  header,
		"payload": payload,
		"raw": map[string]string{
			"header":  parts[0],
			"payload": parts[1],
		},
		"signature": parts[2],
	}

	if alg, ok := header["alg"].(string); ok && strings.EqualFold(alg, "none") {
		result["warning"] = "alg is 'none' -- this token has no cryptographic signature"
	}

	return toolhelp.TextResult(result)
}

// jwt_verify ----------------------------------------------------------------

type jwtVerifyArgs struct {
	Token        string `json:"token" jsonschema:"the raw JWT string to verify"`
	JWKSUrl      string `json:"jwks_url,omitempty" jsonschema:"URL of a JWKS endpoint; key selected by kid header claim"`
	PublicKeyPEM string `json:"public_key_pem,omitempty" jsonschema:"PEM-encoded public key for direct verification"`
	Issuer       string `json:"issuer,omitempty" jsonschema:"expected iss claim value; validated if provided"`
}

func handleJWTVerify(ctx context.Context, _ *mcp.CallToolRequest, args jwtVerifyArgs) (*mcp.CallToolResult, any, error) {
	if args.JWKSUrl == "" && args.PublicKeyPEM == "" {
		return toolhelp.ErrResult("one of jwks_url or public_key_pem is required")
	}
	if args.JWKSUrl != "" && args.PublicKeyPEM != "" {
		return toolhelp.ErrResult("provide jwks_url or public_key_pem, not both")
	}

	parseOpts := []jwt.ParseOption{
		jwt.WithValidate(true),
	}
	if args.Issuer != "" {
		parseOpts = append(parseOpts, jwt.WithIssuer(args.Issuer))
	}

	var token jwt.Token
	var parseErr error

	if args.JWKSUrl != "" {
		keySet, err := jwk.Fetch(ctx, args.JWKSUrl)
		if err != nil {
			return toolhelp.ErrResult(fmt.Sprintf("failed to fetch JWKS from %s: %v", args.JWKSUrl, err))
		}
		parseOpts = append(parseOpts, jwt.WithKeySet(keySet))
		token, parseErr = jwt.Parse([]byte(args.Token), parseOpts...)
	} else {
		key, err := jwk.ParseKey([]byte(args.PublicKeyPEM), jwk.WithPEM(true))
		if err != nil {
			return toolhelp.ErrResult(fmt.Sprintf("failed to parse public key PEM: %v", err))
		}
		// determine algorithm from JWT header
		alg, err := algFromHeader(args.Token)
		if err != nil {
			return toolhelp.ErrResult(fmt.Sprintf("could not determine algorithm from JWT header: %v", err))
		}
		parseOpts = append(parseOpts, jwt.WithKey(alg, key))
		token, parseErr = jwt.Parse([]byte(args.Token), parseOpts...)
	}

	if parseErr != nil {
		return toolhelp.TextResult(map[string]any{
			"valid": false,
			"error": parseErr.Error(),
		})
	}

	claims := map[string]any{}
	for _, key := range token.Keys() {
		var val any
		if err := token.Get(key, &val); err == nil {
			claims[key] = val
		}
	}
	// add human-readable timestamps for standard time claims
	if exp, ok := token.Expiration(); ok {
		claims["exp_human"] = exp.UTC().Format(time.RFC3339)
	}
	if iat, ok := token.IssuedAt(); ok {
		claims["iat_human"] = iat.UTC().Format(time.RFC3339)
	}
	if nbf, ok := token.NotBefore(); ok {
		claims["nbf_human"] = nbf.UTC().Format(time.RFC3339)
	}

	return toolhelp.TextResult(map[string]any{
		"valid":  true,
		"claims": claims,
		"error":  nil,
	})
}

func algFromHeader(tokenStr string) (jwa.SignatureAlgorithm, error) {
	parts := strings.Split(strings.TrimSpace(tokenStr), ".")
	if len(parts) != 3 {
		return jwa.EmptySignatureAlgorithm(), fmt.Errorf("invalid JWT")
	}
	headerBytes, err := base64.RawURLEncoding.DecodeString(parts[0])
	if err != nil {
		return jwa.EmptySignatureAlgorithm(), err
	}
	var header struct {
		Alg string `json:"alg"`
	}
	if err := json.Unmarshal(headerBytes, &header); err != nil {
		return jwa.EmptySignatureAlgorithm(), err
	}
	alg, ok := jwa.LookupSignatureAlgorithm(header.Alg)
	if !ok {
		return jwa.EmptySignatureAlgorithm(), fmt.Errorf("unsupported algorithm %q", header.Alg)
	}
	return alg, nil
}

// register ------------------------------------------------------------------

func registerJWT(s *mcp.Server) {
	mcp.AddTool(s, &mcp.Tool{
		Name:        "jwt_decode",
		Description: "Decode a JWT and inspect its header and payload without verifying the signature. Derives human-readable timestamps and expiry status from standard claims.",
	}, handleJWTDecode)

	mcp.AddTool(s, &mcp.Tool{
		Name:        "jwt_verify",
		Description: "Verify a JWT signature against a JWKS endpoint or a PEM public key. Validates signature, expiry (exp), not-before (nbf), and issuer (iss) if provided.",
	}, handleJWTVerify)
}

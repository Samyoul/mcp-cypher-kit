package web

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"strings"
	"time"

	"github.com/lestrrat-go/jwx/v3/jwa"
	"github.com/lestrrat-go/jwx/v3/jwk"
	"github.com/lestrrat-go/jwx/v3/jwt"
)

// DecodedJWT is the result of DecodeToken.
type DecodedJWT struct {
	Header    map[string]any    `json:"header"`
	Payload   map[string]any    `json:"payload"`
	Raw       map[string]string `json:"raw"`
	Signature string            `json:"signature"`
	Warning   string            `json:"warning,omitempty"`
}

// DecodeToken decodes a JWT and enriches the payload with human-readable
// timestamps. The signature is NOT verified.
func DecodeToken(tokenStr string) (*DecodedJWT, error) {
	parts := strings.Split(strings.TrimSpace(tokenStr), ".")
	if len(parts) != 3 {
		return nil, fmt.Errorf("invalid JWT: expected 3 dot-separated parts")
	}

	headerBytes, err := base64.RawURLEncoding.DecodeString(parts[0])
	if err != nil {
		return nil, fmt.Errorf("invalid JWT header encoding: %v", err)
	}
	payloadBytes, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		return nil, fmt.Errorf("invalid JWT payload encoding: %v", err)
	}

	var header map[string]any
	var payload map[string]any

	if err := json.Unmarshal(headerBytes, &header); err != nil {
		return nil, fmt.Errorf("invalid JWT header JSON: %v", err)
	}
	if err := json.Unmarshal(payloadBytes, &payload); err != nil {
		return nil, fmt.Errorf("invalid JWT payload JSON: %v", err)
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

	result := &DecodedJWT{
		Header:  header,
		Payload: payload,
		Raw: map[string]string{
			"header":  parts[0],
			"payload": parts[1],
		},
		Signature: parts[2],
	}

	if alg, ok := header["alg"].(string); ok {
		result.Warning = algAdvisoryWarning(alg)
		if result.Warning == "" && strings.EqualFold(alg, "none") {
			result.Warning = "alg is 'none' -- this token has no cryptographic signature"
		}
	}

	return result, nil
}

// algAdvisoryWarning returns a warning string for JWT algorithms affected by
// the NSA December 2024 advisory. Returns empty string for unaffected algorithms.
func algAdvisoryWarning(tokenOrAlg string) string {
	alg := tokenOrAlg
	// if passed a full token, extract the alg from the header
	if strings.Contains(tokenOrAlg, ".") {
		parts := strings.Split(strings.TrimSpace(tokenOrAlg), ".")
		if len(parts) == 3 {
			if b, err := base64.RawURLEncoding.DecodeString(parts[0]); err == nil {
				var h struct{ Alg string `json:"alg"` }
				if json.Unmarshal(b, &h) == nil {
					alg = h.Alg
				}
			}
		}
	}
	switch strings.ToUpper(alg) {
	case "ES256":
		return "ES256 uses P-256, which is flagged as likely weakened per NSA Dec 2026 advisory; consider migrating to ES384 or ES512"
	case "EDDSA":
		return "EdDSA uses Ed25519, which is flagged as likely weakened per NSA Dec 2026 advisory; consider migrating to ES384 or ES512"
	case "ES384", "ES512":
		return alg + " uses a P-384/P-521 curve, accepted as an interim measure per NSA Dec 2026 advisory; long-term destination is post-quantum cryptography"
	}
	return ""
}

// JWTVerifyResult is the result of VerifyToken.
type JWTVerifyResult struct {
	Valid    bool           `json:"valid"`
	Claims   map[string]any `json:"claims,omitempty"`
	Error    string         `json:"error,omitempty"`
	Warning  string         `json:"warning,omitempty"`
}

// VerifyToken verifies a JWT signature and returns claims. Returns a Go error
// for hard failures (bad PEM, unreachable JWKS). Returns JWTVerifyResult.Valid=false
// for signature/expiry validation failures.
func VerifyToken(ctx context.Context, token, jwksURL, publicKeyPEM, issuer string) (*JWTVerifyResult, error) {
	parseOpts := []jwt.ParseOption{
		jwt.WithValidate(true),
	}
	if issuer != "" {
		parseOpts = append(parseOpts, jwt.WithIssuer(issuer))
	}

	var tok jwt.Token
	var parseErr error

	if jwksURL != "" {
		keySet, err := jwk.Fetch(ctx, jwksURL)
		if err != nil {
			return nil, fmt.Errorf("failed to fetch JWKS from %s: %v", jwksURL, err)
		}
		parseOpts = append(parseOpts, jwt.WithKeySet(keySet))
		tok, parseErr = jwt.Parse([]byte(token), parseOpts...)
	} else {
		key, err := jwk.ParseKey([]byte(publicKeyPEM), jwk.WithPEM(true))
		if err != nil {
			return nil, fmt.Errorf("failed to parse public key PEM: %v", err)
		}
		alg, err := algFromHeader(token)
		if err != nil {
			return nil, fmt.Errorf("could not determine algorithm from JWT header: %v", err)
		}
		parseOpts = append(parseOpts, jwt.WithKey(alg, key))
		tok, parseErr = jwt.Parse([]byte(token), parseOpts...)
	}

	if parseErr != nil {
		return &JWTVerifyResult{Valid: false, Error: parseErr.Error()}, nil
	}

	claims := map[string]any{}
	for _, key := range tok.Keys() {
		var val any
		if err := tok.Get(key, &val); err == nil {
			claims[key] = val
		}
	}
	if exp, ok := tok.Expiration(); ok {
		claims["exp_human"] = exp.UTC().Format(time.RFC3339)
	}
	if iat, ok := tok.IssuedAt(); ok {
		claims["iat_human"] = iat.UTC().Format(time.RFC3339)
	}
	if nbf, ok := tok.NotBefore(); ok {
		claims["nbf_human"] = nbf.UTC().Format(time.RFC3339)
	}

	result := &JWTVerifyResult{Valid: true, Claims: claims}
	result.Warning = algAdvisoryWarning(token)
	return result, nil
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

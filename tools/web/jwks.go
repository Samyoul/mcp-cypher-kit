package web

import (
	"context"
	"crypto/ecdsa"
	"crypto/ed25519"
	"fmt"

	"github.com/lestrrat-go/jwx/v3/jwk"
)

// JWKSKey holds the parsed info for one key from a JWKS endpoint.
type JWKSKey struct {
	Kid             string `json:"kid,omitempty"`
	Kty             string `json:"kty"`
	Crv             string `json:"crv,omitempty"`
	Alg             string `json:"alg,omitempty"`
	Use             string `json:"use,omitempty"`
	PublicKeyPEM    string `json:"public_key_pem,omitempty"`
	Unsupported     bool   `json:"unsupported,omitempty"`
	AdvisoryWarning string `json:"advisory_warning,omitempty"`
}

// FetchKeys fetches a JWKS endpoint and returns the parsed key set.
func FetchKeys(ctx context.Context, url string) ([]JWKSKey, error) {
	keySet, err := jwk.Fetch(ctx, url)
	if err != nil {
		return nil, fmt.Errorf("failed to fetch JWKS from %s: %v", url, err)
	}

	keys := make([]JWKSKey, 0, keySet.Len())
	for i := 0; i < keySet.Len(); i++ {
		k, _ := keySet.Key(i)

		info := JWKSKey{
			Kty: k.KeyType().String(),
		}
		if kid, ok := k.KeyID(); ok && kid != "" {
			info.Kid = kid
		}
		if alg, ok := k.Algorithm(); ok {
			info.Alg = alg.String()
		}
		if use, ok := k.KeyUsage(); ok && use != "" {
			info.Use = use
		}

		var raw any
		if err := jwk.Export(k, &raw); err != nil {
			info.Unsupported = true
		} else {
			if pemStr, err := marshalPublicKey(raw); err != nil {
				info.Unsupported = true
			} else {
				info.PublicKeyPEM = pemStr
			}
			info.Crv, info.AdvisoryWarning = jwksAdvisoryWarning(raw)
		}

		keys = append(keys, info)
	}

	return keys, nil
}

// jwksAdvisoryWarning returns the curve name and an advisory warning string
// for crypto keys affected by the NSA Dec 2026 advisory.
func jwksAdvisoryWarning(raw any) (crv, warning string) {
	switch k := raw.(type) {
	case *ecdsa.PublicKey:
		crv = k.Curve.Params().Name
		switch crv {
		case "P-256":
			warning = "P-256 is flagged as likely weakened per NSA Dec 2026 advisory; consider migrating to P-384 or P-521"
		case "P-384", "P-521":
			warning = crv + " is accepted as an interim measure per NSA Dec 2026 advisory; long-term destination is post-quantum cryptography"
		}
	case ed25519.PublicKey:
		crv = "Ed25519"
		warning = "Ed25519 is flagged as likely weakened per NSA Dec 2026 advisory; consider migrating to ECDSA P-384 or P-521"
	}
	return crv, warning
}

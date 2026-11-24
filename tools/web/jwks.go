package web

import (
	"context"
	"fmt"

	"github.com/lestrrat-go/jwx/v3/jwk"
)

// JWKSKey holds the parsed info for one key from a JWKS endpoint.
type JWKSKey struct {
	Kid          string `json:"kid,omitempty"`
	Kty          string `json:"kty"`
	Alg          string `json:"alg,omitempty"`
	Use          string `json:"use,omitempty"`
	PublicKeyPEM string `json:"public_key_pem,omitempty"`
	Unsupported  bool   `json:"unsupported,omitempty"`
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
		} else if pemStr, err := marshalPublicKey(raw); err != nil {
			info.Unsupported = true
		} else {
			info.PublicKeyPEM = pemStr
		}

		keys = append(keys, info)
	}

	return keys, nil
}

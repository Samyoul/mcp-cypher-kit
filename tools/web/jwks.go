package web

import (
	"context"
	"fmt"

	"github.com/Samyoul/mcp-cypher-kit/tools/toolhelp"
	"github.com/lestrrat-go/jwx/v3/jwk"
	"github.com/modelcontextprotocol/go-sdk/mcp"
)

type jwksFetchArgs struct {
	URL string `json:"url" jsonschema:"the JWKS endpoint URL"`
}

func handleJWKSFetch(ctx context.Context, _ *mcp.CallToolRequest, args jwksFetchArgs) (*mcp.CallToolResult, any, error) {
	keySet, err := jwk.Fetch(ctx, args.URL)
	if err != nil {
		return toolhelp.ErrResult(fmt.Sprintf("failed to fetch JWKS from %s: %v", args.URL, err))
	}

	type keyInfo struct {
		Kid          string `json:"kid,omitempty"`
		Kty          string `json:"kty"`
		Alg          string `json:"alg,omitempty"`
		Use          string `json:"use,omitempty"`
		PublicKeyPEM string `json:"public_key_pem,omitempty"`
		Unsupported  bool   `json:"unsupported,omitempty"`
	}

	keys := make([]keyInfo, 0, keySet.Len())
	for i := 0; i < keySet.Len(); i++ {
		k, _ := keySet.Key(i)

		info := keyInfo{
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
		} else if pemStr, err := toolhelp.MarshalPublicKey(raw); err != nil {
			info.Unsupported = true
		} else {
			info.PublicKeyPEM = pemStr
		}

		keys = append(keys, info)
	}

	return toolhelp.TextResult(map[string]any{
		"keys":      keys,
		"key_count": len(keys),
	})
}

func registerJWKS(s *mcp.Server) {
	mcp.AddTool(s, &mcp.Tool{
		Name:        "jwks_fetch",
		Description: "Fetch and display the public keys from a JWKS endpoint. Each key includes a public_key_pem field ready to pass into jwt_verify or ecdsa_verify.",
	}, handleJWKSFetch)
}

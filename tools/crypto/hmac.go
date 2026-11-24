package crypto

import (
	"context"
	"crypto/hmac"
	"crypto/sha1"
	"crypto/sha256"
	"crypto/sha512"
	"fmt"
	"hash"
	"os"

	"github.com/Samyoul/mcp-cypher-kit/tools/toolhelp"
	"github.com/modelcontextprotocol/go-sdk/mcp"
)

type hmacArgs struct {
	Data           string `json:"data" jsonschema:"data to authenticate"`
	Encoding       string `json:"encoding,omitempty" jsonschema:"encoding of input data if binary: hex or base64"`
	SecretEnv      string `json:"secret_env" jsonschema:"name of the environment variable containing the HMAC secret"`
	Algorithm      string `json:"algorithm,omitempty" jsonschema:"hash algorithm: sha256 (default), sha512, sha1"`
	Tag            string `json:"tag,omitempty" jsonschema:"expected MAC tag to verify; must match output_encoding; if provided the response includes a 'valid' field"`
	OutputEncoding string `json:"output_encoding,omitempty" jsonschema:"encoding of the MAC output: hex (default) or base64"`
}

func handleHMAC(_ context.Context, _ *mcp.CallToolRequest, args hmacArgs) (*mcp.CallToolResult, any, error) {
	if args.SecretEnv == "" {
		return toolhelp.ErrResult("secret_env is required")
	}
	secret := os.Getenv(args.SecretEnv)
	if secret == "" {
		return toolhelp.ErrResult(fmt.Sprintf("environment variable %q is not set or empty", args.SecretEnv))
	}

	dataBytes, err := toolhelp.DecodeData(args.Data, args.Encoding)
	if err != nil {
		return toolhelp.ErrResult(fmt.Sprintf("invalid data: %v", err))
	}

	outEncoding := args.OutputEncoding
	if outEncoding == "" {
		outEncoding = "hex"
	}

	alg := args.Algorithm
	if alg == "" {
		alg = "sha256"
	}

	h, err := newHMACHash(alg, []byte(secret))
	if err != nil {
		return toolhelp.ErrResult(err.Error())
	}
	h.Write(dataBytes)
	mac := h.Sum(nil)

	encoded, err := toolhelp.EncodeData(mac, outEncoding)
	if err != nil {
		return toolhelp.ErrResult(err.Error())
	}

	result := map[string]any{
		"mac":       encoded,
		"algorithm": alg,
	}

	if args.Tag != "" {
		tagBytes, err := toolhelp.DecodeData(args.Tag, outEncoding)
		if err != nil {
			return toolhelp.ErrResult(fmt.Sprintf("invalid tag encoding: %v", err))
		}
		result["valid"] = hmac.Equal(mac, tagBytes)
	}

	return toolhelp.TextResult(result)
}

func newHMACHash(algorithm string, key []byte) (hash.Hash, error) {
	switch algorithm {
	case "sha256":
		return hmac.New(sha256.New, key), nil
	case "sha512":
		return hmac.New(sha512.New, key), nil
	case "sha1":
		return hmac.New(sha1.New, key), nil
	default:
		return nil, fmt.Errorf("unknown algorithm %q: use sha256, sha512, or sha1", algorithm)
	}
}

func registerHMAC(s *mcp.Server) {
	mcp.AddTool(s, &mcp.Tool{
		Name:        "hmac",
		Description: "Compute an HMAC tag over data using a secret read from an environment variable. The secret never appears in the conversation. Optionally verify a tag using constant-time comparison. Supports sha256 (default), sha512, and sha1.",
	}, handleHMAC)
}

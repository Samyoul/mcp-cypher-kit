package tools

import (
	"context"
	ghmac "crypto/hmac"
	"encoding/hex"
	"fmt"
	"os"

	"github.com/Samyoul/mcp-cypher-kit/tools/crypto"
	"github.com/Samyoul/mcp-cypher-kit/tools/toolhelp"
	"github.com/modelcontextprotocol/go-sdk/mcp"
)

// --- hash ---

type hashArgs struct {
	Data           string   `json:"data"                      jsonschema:"data to hash"`
	Encoding       string   `json:"encoding,omitempty"        jsonschema:"encoding of input data if binary: hex or base64"`
	Algorithms     []string `json:"algorithms,omitempty"      jsonschema:"subset of [sha256, sha512, keccak256, blake2b256]; defaults to all four"`
	OutputEncoding string   `json:"output_encoding,omitempty" jsonschema:"encoding of output digests: hex (default) or base64"`
}

func handleHash(_ context.Context, _ *mcp.CallToolRequest, args hashArgs) (*mcp.CallToolResult, any, error) {
	dataBytes, err := toolhelp.DecodeData(args.Data, args.Encoding)
	if err != nil {
		return toolhelp.ErrResult(fmt.Sprintf("invalid data: %v", err))
	}

	outEncoding := args.OutputEncoding
	if outEncoding == "" {
		outEncoding = "hex"
	}

	algs := args.Algorithms
	if len(algs) == 0 {
		algs = crypto.AllAlgorithms
	}

	result := map[string]any{}
	for _, alg := range algs {
		digest, err := crypto.HashData(dataBytes, alg)
		if err != nil {
			return toolhelp.ErrResult(err.Error())
		}
		encoded, err := toolhelp.EncodeData(digest, outEncoding)
		if err != nil {
			return toolhelp.ErrResult(err.Error())
		}
		result[alg] = encoded
	}

	return toolhelp.TextResult(result)
}

func registerHash(s *mcp.Server) {
	mcp.AddTool(s, &mcp.Tool{
		Name:        "hash",
		Description: "Hash data using sha256, sha512, keccak256 (Ethereum-compatible), and/or blake2b256. Output encoding defaults to hex; set output_encoding to base64 if needed.",
	}, handleHash)
}

// --- hmac ---

type hmacArgs struct {
	Data           string `json:"data"                      jsonschema:"data to authenticate"`
	Encoding       string `json:"encoding,omitempty"        jsonschema:"encoding of input data if binary: hex or base64"`
	SecretEnv      string `json:"secret_env"                jsonschema:"name of the environment variable containing the HMAC secret"`
	Algorithm      string `json:"algorithm,omitempty"       jsonschema:"hash algorithm: sha256 (default), sha512, sha1"`
	Tag            string `json:"tag,omitempty"             jsonschema:"expected MAC tag to verify; must match output_encoding; if provided the response includes a 'valid' field"`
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

	mac, err := crypto.Compute(dataBytes, alg, []byte(secret))
	if err != nil {
		return toolhelp.ErrResult(err.Error())
	}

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
		result["valid"] = ghmac.Equal(mac, tagBytes)
	}

	return toolhelp.TextResult(result)
}

func registerHMAC(s *mcp.Server) {
	mcp.AddTool(s, &mcp.Tool{
		Name:        "hmac",
		Description: "Compute an HMAC tag over data using a secret read from an environment variable. The secret never appears in the conversation. Optionally verify a tag using constant-time comparison. Supports sha256 (default), sha512, and sha1.",
	}, handleHMAC)
}

// --- merkle_verify ---

type merkleVerifyArgs struct {
	Leaf          string             `json:"leaf"                     jsonschema:"hex-encoded leaf hash, or raw data if leaf_is_raw is true"`
	LeafIsRaw     bool               `json:"leaf_is_raw,omitempty"    jsonschema:"if true, leaf is raw data to hash before verification"`
	Proof         []crypto.ProofNode `json:"proof"                    jsonschema:"ordered proof nodes, each with hash (hex) and position (left or right)"`
	Root          string             `json:"root"                     jsonschema:"expected Merkle root (hex)"`
	HashAlgorithm string             `json:"hash_algorithm,omitempty" jsonschema:"sha256 (default) or keccak256"`
	SortedPairs   bool               `json:"sorted_pairs,omitempty"   jsonschema:"if true, sort each pair before hashing (OpenZeppelin/Ethereum compatible)"`
}

func handleMerkleVerify(_ context.Context, _ *mcp.CallToolRequest, args merkleVerifyArgs) (*mcp.CallToolResult, any, error) {
	alg := args.HashAlgorithm
	if alg == "" {
		alg = "sha256"
	}

	var leafHash []byte
	if args.LeafIsRaw {
		digest, err := crypto.HashData([]byte(args.Leaf), alg)
		if err != nil {
			return toolhelp.ErrResult(err.Error())
		}
		leafHash = digest
	} else {
		b, err := hex.DecodeString(args.Leaf)
		if err != nil {
			return toolhelp.ErrResult(fmt.Sprintf("invalid leaf hex: %v", err))
		}
		leafHash = b
	}

	rootHash, err := hex.DecodeString(args.Root)
	if err != nil {
		return toolhelp.ErrResult(fmt.Sprintf("invalid root hex: %v", err))
	}

	result, err := crypto.VerifyMerkle(leafHash, rootHash, args.Proof, alg, args.SortedPairs)
	if err != nil {
		return toolhelp.ErrResult(err.Error())
	}

	return toolhelp.TextResult(map[string]any{
		"valid":         result.Valid,
		"computed_root": result.ComputedRoot,
		"expected_root": result.ExpectedRoot,
		"steps":         result.Steps,
	})
}

func registerMerkle(s *mcp.Server) {
	mcp.AddTool(s, &mcp.Tool{
		Name:        "merkle_verify",
		Description: "Verify that a leaf is included in a Merkle tree given the root and proof path. Supports explicit left/right positioning and sorted-pair mode (OpenZeppelin/Ethereum compatible).",
	}, handleMerkleVerify)
}

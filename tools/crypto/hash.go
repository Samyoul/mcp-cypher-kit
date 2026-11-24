package crypto

import (
	"context"
	"crypto/sha1"
	"crypto/sha256"
	"crypto/sha512"
	"fmt"

	"github.com/Samyoul/mcp-cypher-kit/tools/toolhelp"
	"github.com/modelcontextprotocol/go-sdk/mcp"
	"golang.org/x/crypto/blake2b"
	"golang.org/x/crypto/sha3"
)

var allAlgorithms = []string{"sha256", "sha512", "keccak256", "blake2b256"}

type hashArgs struct {
	Data           string   `json:"data" jsonschema:"data to hash"`
	Encoding       string   `json:"encoding,omitempty" jsonschema:"encoding of input data if binary: hex or base64"`
	Algorithms     []string `json:"algorithms,omitempty" jsonschema:"subset of [sha256, sha512, keccak256, blake2b256]; defaults to all four"`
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
		algs = allAlgorithms
	}

	result := map[string]any{}
	for _, alg := range algs {
		digest, err := hashData(dataBytes, alg)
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

// hashData hashes b with the named algorithm and returns the digest bytes.
func hashData(b []byte, algorithm string) ([]byte, error) {
	switch algorithm {
	case "sha1":
		d := sha1.Sum(b)
		return d[:], nil
	case "sha256":
		d := sha256.Sum256(b)
		return d[:], nil
	case "sha384":
		d := sha512.Sum384(b)
		return d[:], nil
	case "sha512":
		d := sha512.Sum512(b)
		return d[:], nil
	case "keccak256":
		h := sha3.NewLegacyKeccak256()
		h.Write(b)
		return h.Sum(nil), nil
	case "blake2b256":
		h, err := blake2b.New256(nil)
		if err != nil {
			return nil, fmt.Errorf("blake2b256: %w", err)
		}
		h.Write(b)
		return h.Sum(nil), nil
	default:
		return nil, fmt.Errorf("unknown hash algorithm %q: use sha256, sha384, sha512, keccak256, or blake2b256", algorithm)
	}
}

// hashBytes is a convenience wrapper for fingerprinting.
func hashBytes(b []byte, algorithm string) []byte {
	d, _ := hashData(b, algorithm)
	return d
}

func registerHash(s *mcp.Server) {
	mcp.AddTool(s, &mcp.Tool{
		Name:        "hash",
		Description: "Hash data using sha256, sha512, keccak256 (Ethereum-compatible), and/or blake2b256. Output encoding defaults to hex; set output_encoding to base64 if needed.",
	}, handleHash)
}

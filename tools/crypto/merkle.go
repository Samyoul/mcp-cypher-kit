package crypto

import (
	"bytes"
	"context"
	"encoding/hex"
	"fmt"

	"github.com/Samyoul/mcp-cypher-kit/tools/toolhelp"
	"github.com/modelcontextprotocol/go-sdk/mcp"
)

type merkleProofNode struct {
	Hash     string `json:"hash"`
	Position string `json:"position,omitempty"` // "left" or "right"; ignored when sorted_pairs is true
}

type merkleVerifyArgs struct {
	Leaf          string            `json:"leaf" jsonschema:"hex-encoded leaf hash, or raw data if leaf_is_raw is true"`
	LeafIsRaw     bool              `json:"leaf_is_raw,omitempty" jsonschema:"if true, leaf is raw data to hash before verification"`
	Proof         []merkleProofNode `json:"proof" jsonschema:"ordered proof nodes, each with hash (hex) and position (left or right)"`
	Root          string            `json:"root" jsonschema:"expected Merkle root (hex)"`
	HashAlgorithm string            `json:"hash_algorithm,omitempty" jsonschema:"sha256 (default) or keccak256"`
	SortedPairs   bool              `json:"sorted_pairs,omitempty" jsonschema:"if true, sort each pair before hashing (OpenZeppelin/Ethereum compatible); position in proof nodes is ignored"`
}

type merkleStep struct {
	Left   string `json:"left"`
	Right  string `json:"right"`
	Result string `json:"result"`
}

func handleMerkleVerify(_ context.Context, _ *mcp.CallToolRequest, args merkleVerifyArgs) (*mcp.CallToolResult, any, error) {
	alg := args.HashAlgorithm
	if alg == "" {
		alg = "sha256"
	}

	// resolve leaf
	var current []byte
	if args.LeafIsRaw {
		digest, err := hashData([]byte(args.Leaf), alg)
		if err != nil {
			return toolhelp.ErrResult(err.Error())
		}
		current = digest
	} else {
		b, err := hex.DecodeString(args.Leaf)
		if err != nil {
			return toolhelp.ErrResult(fmt.Sprintf("invalid leaf hex: %v", err))
		}
		current = b
	}

	// decode expected root
	expectedRoot, err := hex.DecodeString(args.Root)
	if err != nil {
		return toolhelp.ErrResult(fmt.Sprintf("invalid root hex: %v", err))
	}

	steps := make([]merkleStep, 0, len(args.Proof))

	for _, node := range args.Proof {
		sibling, err := hex.DecodeString(node.Hash)
		if err != nil {
			return toolhelp.ErrResult(fmt.Sprintf("invalid proof node hash %q: %v", node.Hash, err))
		}

		var left, right []byte
		if args.SortedPairs {
			if bytes.Compare(current, sibling) <= 0 {
				left, right = current, sibling
			} else {
				left, right = sibling, current
			}
		} else {
			switch node.Position {
			case "left":
				left, right = sibling, current
			case "right":
				left, right = current, sibling
			default:
				return toolhelp.ErrResult(fmt.Sprintf("proof node position must be 'left' or 'right', got %q", node.Position))
			}
		}

		combined := append(left, right...)
		parent, err := hashData(combined, alg)
		if err != nil {
			return toolhelp.ErrResult(err.Error())
		}

		steps = append(steps, merkleStep{
			Left:   hex.EncodeToString(left),
			Right:  hex.EncodeToString(right),
			Result: hex.EncodeToString(parent),
		})

		current = parent
	}

	computedRoot := hex.EncodeToString(current)
	expectedRootHex := hex.EncodeToString(expectedRoot)
	valid := computedRoot == expectedRootHex

	return toolhelp.TextResult(map[string]any{
		"valid":         valid,
		"computed_root": computedRoot,
		"expected_root": expectedRootHex,
		"steps":         steps,
	})
}

func registerMerkle(s *mcp.Server) {
	mcp.AddTool(s, &mcp.Tool{
		Name:        "merkle_verify",
		Description: "Verify that a leaf is included in a Merkle tree given the root and proof path. Supports explicit left/right positioning and sorted-pair mode (OpenZeppelin/Ethereum compatible).",
	}, handleMerkleVerify)
}

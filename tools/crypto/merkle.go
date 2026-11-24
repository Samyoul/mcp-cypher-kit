package crypto

import (
	"bytes"
	"encoding/hex"
	"fmt"
)

// ProofNode is one step in a Merkle inclusion proof.
type ProofNode struct {
	Hash     string `json:"hash"`
	Position string `json:"position,omitempty"` // "left" or "right"; ignored when sortedPairs is true
}

// VerifyStep records the input/output at one level of a proof.
type VerifyStep struct {
	Left   string `json:"left"`
	Right  string `json:"right"`
	Result string `json:"result"`
}

// VerifyResult is returned by VerifyMerkle.
type VerifyResult struct {
	Valid        bool         `json:"valid"`
	ComputedRoot string       `json:"computed_root"`
	ExpectedRoot string       `json:"expected_root"`
	Steps        []VerifyStep `json:"steps"`
}

// VerifyMerkle verifies a Merkle inclusion proof. leafHash and rootHash must be
// the raw digest bytes (not hex-encoded). Proof node Hash fields are hex-encoded
// sibling hashes. algorithm defaults to "sha256" when empty.
func VerifyMerkle(leafHash []byte, rootHash []byte, proof []ProofNode, algorithm string, sortedPairs bool) (*VerifyResult, error) {
	if algorithm == "" {
		algorithm = "sha256"
	}

	current := leafHash
	steps := make([]VerifyStep, 0, len(proof))

	for _, node := range proof {
		sibling, err := hex.DecodeString(node.Hash)
		if err != nil {
			return nil, fmt.Errorf("invalid proof node hash %q: %v", node.Hash, err)
		}

		var left, right []byte
		if sortedPairs {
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
				return nil, fmt.Errorf("proof node position must be 'left' or 'right', got %q", node.Position)
			}
		}

		combined := append(left, right...) //nolint:gocritic
		parent, err := HashData(combined, algorithm)
		if err != nil {
			return nil, err
		}

		steps = append(steps, VerifyStep{
			Left:   hex.EncodeToString(left),
			Right:  hex.EncodeToString(right),
			Result: hex.EncodeToString(parent),
		})

		current = parent
	}

	computedRoot := hex.EncodeToString(current)
	expectedRoot := hex.EncodeToString(rootHash)
	return &VerifyResult{
		Valid:        computedRoot == expectedRoot,
		ComputedRoot: computedRoot,
		ExpectedRoot: expectedRoot,
		Steps:        steps,
	}, nil
}

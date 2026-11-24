package crypto

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"testing"

	"github.com/modelcontextprotocol/go-sdk/mcp"
)

// staticVectors holds pre-computed values for a 4-leaf tree with leaves sha256/keccak256("a".."d").
// Generated once and hardcoded so tests are deterministic without relying on hashData being correct.
//
// Tree shape:
//
//	       root
//	      /    \
//	   AB          CD
//	  /  \        /  \
//	leafA leafB leafC leafD
var staticVectors = map[string]struct {
	leafA, leafB, leafC, leafD string
	ab, cd, root               string
	abS, cdS, rootS            string // sorted-pairs variants
}{
	"sha256": {
		leafA: "ca978112ca1bbdcafac231b39a23dc4da786eff8147c4e72b9807785afee48bb",
		leafB: "3e23e8160039594a33894f6564e1b1348bbd7a0088d42c4acb73eeaed59c009d",
		leafC: "2e7d2c03a9507ae265ecf5b5356885a53393a2029d241394997265a1a25aefc6",
		leafD: "18ac3e7343f016890c510e93f935261169d9e3f565436429830faf0934f4f8e4",
		ab:    "e5a01fee14e0ed5c48714f22180f25ad8365b53f9779f79dc4a3d7e93963f94a",
		cd:    "bffe0b34dba16bc6fac17c08bac55d676cded5a4ade41fe2c9924a5dde8f3e5b",
		root:  "14ede5e8e97ad9372327728f5099b95604a39593cac3bd38a343ad76205213e7",
		abS:   "18d79cb747ea174c59f3a3b41768672526d56fecc58360a99d283d0f9b0a3cc0",
		cdS:   "800e03ddb2432933692401d1631850c0af91953fd9c8f3874488c0541dfcf413",
		rootS: "4c6aae040ffada3d02598207b8485fcbe161c03f4cb3f660e4d341e7496ff3b2",
	},
	"keccak256": {
		leafA: "3ac225168df54212a25c1c01fd35bebfea408fdac2e31ddd6f80a4bbf9a5f1cb",
		leafB: "b5553de315e0edf504d9150af82dafa5c4667fa618ed0a6f19c69b41166c5510",
		leafC: "0b42b6393c1f53060fe3ddbfcd7aadcca894465a5a438f69c87d790b2299b9b2",
		leafD: "f1918e8562236eb17adc8502332f4c9c82bc14e19bfc0aa10ab674ff75b3d2f3",
		ab:    "805b21d846b189efaeb0377d6bb0d201b3872a363e607c25088f025b0c6ae1f8",
		cd:    "d253a52d4cb00de2895e85f2529e2976e6aaaa5c18106b68ab66813e14415669",
		root:  "68203f90e9d07dc5859259d7536e87a6ba9d345f2552b5b9de2999ddce9ce1bf",
		abS:   "805b21d846b189efaeb0377d6bb0d201b3872a363e607c25088f025b0c6ae1f8",
		cdS:   "d253a52d4cb00de2895e85f2529e2976e6aaaa5c18106b68ab66813e14415669",
		rootS: "68203f90e9d07dc5859259d7536e87a6ba9d345f2552b5b9de2999ddce9ce1bf",
	},
}

// static16LeafVectors holds pre-computed proof paths for leaf0 (hash("a")) in a
// 16-leaf tree with leaves hash("a")..hash("p"), in both explicit and sorted modes.
var static16LeafVectors = map[string]struct {
	leaf, root string
	proof      []string // explicit right-sibling path
	rootS      string
	proofS     []string // sorted-pairs sibling path
}{
	"sha256": {
		leaf: "ca978112ca1bbdcafac231b39a23dc4da786eff8147c4e72b9807785afee48bb",
		root: "2eb4698fb52b0cd41d51e50f1878c2c23fdba3be61c73da456a8c40aea13003c",
		proof: []string{
			"3e23e8160039594a33894f6564e1b1348bbd7a0088d42c4acb73eeaed59c009d",
			"bffe0b34dba16bc6fac17c08bac55d676cded5a4ade41fe2c9924a5dde8f3e5b",
			"8e2c530a100033894555cde1c7d4e36f7c6e553ee3914022ec7a13e1196baed2",
			"5a2419accdde223b023d7bd53f4c58758207598b227c31e92c4120593c9e4ca3",
		},
		rootS: "7f7cb0c2339cad8f863d4289eeee550540f079c3d4ddc3fcaea2937806a9f579",
		proofS: []string{
			"3e23e8160039594a33894f6564e1b1348bbd7a0088d42c4acb73eeaed59c009d",
			"800e03ddb2432933692401d1631850c0af91953fd9c8f3874488c0541dfcf413",
			"04c541ac1be677f77fa0bf8bfbc5b560a75b7370837668a1d2f25dc1236fb26c",
			"0bc9fc15b0a09c4d9ae09d16dfd6a130f75baab201f6417f726dbfc1ef23d33e",
		},
	},
	"keccak256": {
		leaf: "3ac225168df54212a25c1c01fd35bebfea408fdac2e31ddd6f80a4bbf9a5f1cb",
		root: "c5807e1060e07da1827f90799f65984a9d52b33d5011e7f43a7bc54f1194fd9b",
		proof: []string{
			"b5553de315e0edf504d9150af82dafa5c4667fa618ed0a6f19c69b41166c5510",
			"d253a52d4cb00de2895e85f2529e2976e6aaaa5c18106b68ab66813e14415669",
			"f313fc9eb1c4864b1b8e78296656fb7831cc0ed46361bf3452db1c4cec430050",
			"0498dc895f65b375f4aa8193fe1510c5f7c3480a534877620d65de1afdadf5fc",
		},
		rootS: "e7ae50e782cbf16cddca4fb340415ed5203a28781d47c20b81e717c4332b97d9",
		proofS: []string{
			"b5553de315e0edf504d9150af82dafa5c4667fa618ed0a6f19c69b41166c5510",
			"d253a52d4cb00de2895e85f2529e2976e6aaaa5c18106b68ab66813e14415669",
			"65d48a9a71389c608324abbe0156c2f0dd4f751d76d5f789779f4b1a25ef4a02",
			"83d4f0b3ec29205d420087ea6fd7d4921dd43df3493df649bce90811a6aa8ef8",
		},
	},
}

// static16LeafLeaf5Vectors holds proof paths for leaf index 5 (hash("f")) in the same
// 16-leaf tree, giving a mixed left/right path: left, right, left, right.
var static16LeafLeaf5Vectors = map[string]struct {
	leaf, root string
	proof      []merkleProofNode
}{
	"sha256": {
		leaf: "252f10c83610ebca1a059c0bae8255eba2f95be4d1d7bcfa89d7248a82d9f111",
		root: "2eb4698fb52b0cd41d51e50f1878c2c23fdba3be61c73da456a8c40aea13003c",
		proof: []merkleProofNode{
			{Hash: "3f79bb7b435b05321651daefd374cdc681dc06faa65e374e38337b88ca046dea", Position: "left"},
			{Hash: "140257c1540113794d2ae3394879e586ca5caebca19663ff87417892cf36fd23", Position: "right"},
			{Hash: "14ede5e8e97ad9372327728f5099b95604a39593cac3bd38a343ad76205213e7", Position: "left"},
			{Hash: "5a2419accdde223b023d7bd53f4c58758207598b227c31e92c4120593c9e4ca3", Position: "right"},
		},
	},
	"keccak256": {
		leaf: "d1e8aeb79500496ef3dc2e57ba746a8315d048b7a664a2bf948db4fa91960483",
		root: "c5807e1060e07da1827f90799f65984a9d52b33d5011e7f43a7bc54f1194fd9b",
		proof: []merkleProofNode{
			{Hash: "a8982c89d80987fb9a510e25981ee9170206be21af3c8e0eb312ef1d3382e761", Position: "left"},
			{Hash: "e18a5c2ee5202ecdefed683f03145b1343304dbed01aecb94032b7f801844f0a", Position: "right"},
			{Hash: "68203f90e9d07dc5859259d7536e87a6ba9d345f2552b5b9de2999ddce9ce1bf", Position: "left"},
			{Hash: "0498dc895f65b375f4aa8193fe1510c5f7c3480a534877620d65de1afdadf5fc", Position: "right"},
		},
	},
}

// rawJSON4DeepProof is a 4-deep proof for leaf0 (sha256("a")) in a 16-leaf tree,
// all siblings to the right.
var rawJSON4DeepProof = json.RawMessage(`{
	"leaf": "ca978112ca1bbdcafac231b39a23dc4da786eff8147c4e72b9807785afee48bb",
	"proof": [
		{"hash": "3e23e8160039594a33894f6564e1b1348bbd7a0088d42c4acb73eeaed59c009d", "position": "right"},
		{"hash": "bffe0b34dba16bc6fac17c08bac55d676cded5a4ade41fe2c9924a5dde8f3e5b", "position": "right"},
		{"hash": "8e2c530a100033894555cde1c7d4e36f7c6e553ee3914022ec7a13e1196baed2", "position": "right"},
		{"hash": "5a2419accdde223b023d7bd53f4c58758207598b227c31e92c4120593c9e4ca3", "position": "right"}
	],
	"root": "2eb4698fb52b0cd41d51e50f1878c2c23fdba3be61c73da456a8c40aea13003c",
	"hash_algorithm": "sha256"
}`)

// rawJSONInvalidProof is a valid proof structure but with a corrupted root -- the
// last byte is flipped so the computed root will not match.
var rawJSONInvalidProof = json.RawMessage(`{
	"leaf": "ca978112ca1bbdcafac231b39a23dc4da786eff8147c4e72b9807785afee48bb",
	"proof": [
		{"hash": "3e23e8160039594a33894f6564e1b1348bbd7a0088d42c4acb73eeaed59c009d", "position": "right"},
		{"hash": "bffe0b34dba16bc6fac17c08bac55d676cded5a4ade41fe2c9924a5dde8f3e5b", "position": "right"}
	],
	"root": "14ede5e8e97ad9372327728f5099b95604a39593cac3bd38a343ad76205213e8",
	"hash_algorithm": "sha256"
}`)

// rawJSONRawTextInput uses leaf_is_raw=true with the plaintext "a"; the server hashes
// it to sha256("a") before verifying the 2-node proof against the 4-leaf tree root.
var rawJSONRawTextInput = json.RawMessage(`{
	"leaf": "a",
	"leaf_is_raw": true,
	"proof": [
		{"hash": "3e23e8160039594a33894f6564e1b1348bbd7a0088d42c4acb73eeaed59c009d", "position": "right"},
		{"hash": "bffe0b34dba16bc6fac17c08bac55d676cded5a4ade41fe2c9924a5dde8f3e5b", "position": "right"}
	],
	"root": "14ede5e8e97ad9372327728f5099b95604a39593cac3bd38a343ad76205213e7",
	"hash_algorithm": "sha256"
}`)

// newTestServer spins up the full registered server and returns a connected
// client session. This exercises the JSON deserialisation path that the MCP
// client uses, not just direct Go struct calls.
func newTestServer(t *testing.T) *mcp.ClientSession {
	t.Helper()
	ctx := context.Background()
	server := mcp.NewServer(&mcp.Implementation{Name: "test", Version: "0.0.1"}, nil)
	Register(server)
	ct, st := mcp.NewInMemoryTransports()
	if _, err := server.Connect(ctx, st, nil); err != nil {
		t.Fatalf("server.Connect: %v", err)
	}
	client := mcp.NewClient(&mcp.Implementation{Name: "test-client", Version: "0.0.1"}, nil)
	cs, err := client.Connect(ctx, ct, nil)
	if err != nil {
		t.Fatalf("client.Connect: %v", err)
	}
	t.Cleanup(func() { cs.Close() })
	return cs
}

// buildTree constructs a 4-leaf Merkle tree and returns the leaf hashes and root.
// Tree structure:
//
//	       root
//	      /    \
//	   AB          CD
//	  /  \        /  \
//	leafA leafB leafC leafD
func buildTree(t *testing.T, alg string, sorted bool) (leafA, leafB, leafC, leafD, ab, cd, root []byte) {
	t.Helper()
	hash := func(data []byte) []byte {
		d, err := hashData(data, alg)
		if err != nil {
			t.Fatalf("hashData: %v", err)
		}
		return d
	}
	sortedPair := func(a, b []byte) []byte {
		if sorted && mustCompare(a, b) > 0 {
			a, b = b, a
		}
		return append(a, b...)
	}

	leafA = hash([]byte("a"))
	leafB = hash([]byte("b"))
	leafC = hash([]byte("c"))
	leafD = hash([]byte("d"))
	ab = hash(sortedPair(leafA, leafB))
	cd = hash(sortedPair(leafC, leafD))
	root = hash(sortedPair(ab, cd))
	return
}

func mustCompare(a, b []byte) int {
	for i := range a {
		if i >= len(b) {
			return 1
		}
		if a[i] < b[i] {
			return -1
		}
		if a[i] > b[i] {
			return 1
		}
	}
	if len(a) < len(b) {
		return -1
	}
	return 0
}

func callMerkleVerify(t *testing.T, args merkleVerifyArgs) map[string]any {
	t.Helper()
	result, _, err := handleMerkleVerify(context.Background(), &mcp.CallToolRequest{}, args)
	if err != nil {
		t.Fatalf("handleMerkleVerify returned error: %v", err)
	}
	if result.IsError {
		t.Fatalf("handleMerkleVerify returned error result: %s", result.Content[0].(*mcp.TextContent).Text)
	}
	var out map[string]any
	if err := json.Unmarshal([]byte(result.Content[0].(*mcp.TextContent).Text), &out); err != nil {
		t.Fatalf("failed to unmarshal result: %v", err)
	}
	return out
}

func TestMerkleVerify_StaticVectors_4DeepMixedPositions(t *testing.T) {
	for alg, v := range static16LeafLeaf5Vectors {
		t.Run(alg, func(t *testing.T) {
			out := callMerkleVerify(t, merkleVerifyArgs{
				Leaf:          v.leaf,
				Proof:         v.proof,
				Root:          v.root,
				HashAlgorithm: alg,
			})
			if out["valid"] != true {
				t.Errorf("expected valid=true, computed_root=%v", out["computed_root"])
			}
			if out["computed_root"] != v.root {
				t.Errorf("computed_root=%v, want %v", out["computed_root"], v.root)
			}
		})
	}
}

func TestMerkleVerify_StaticVectors_4DeepProof(t *testing.T) {
	for alg, v := range static16LeafVectors {
		t.Run(alg+"_explicit", func(t *testing.T) {
			proof := make([]merkleProofNode, len(v.proof))
			for i, h := range v.proof {
				proof[i] = merkleProofNode{Hash: h, Position: "right"}
			}
			out := callMerkleVerify(t, merkleVerifyArgs{
				Leaf:          v.leaf,
				Proof:         proof,
				Root:          v.root,
				HashAlgorithm: alg,
			})
			if out["valid"] != true {
				t.Errorf("expected valid=true, computed_root=%v", out["computed_root"])
			}
			if out["computed_root"] != v.root {
				t.Errorf("computed_root=%v, want %v", out["computed_root"], v.root)
			}
		})
		t.Run(alg+"_sorted", func(t *testing.T) {
			proof := make([]merkleProofNode, len(v.proofS))
			for i, h := range v.proofS {
				proof[i] = merkleProofNode{Hash: h}
			}
			out := callMerkleVerify(t, merkleVerifyArgs{
				Leaf:          v.leaf,
				SortedPairs:   true,
				Proof:         proof,
				Root:          v.rootS,
				HashAlgorithm: alg,
			})
			if out["valid"] != true {
				t.Errorf("expected valid=true, computed_root=%v", out["computed_root"])
			}
			if out["computed_root"] != v.rootS {
				t.Errorf("computed_root=%v, want %v", out["computed_root"], v.rootS)
			}
		})
	}
}

func TestMerkleVerify_StaticVectors_Explicit(t *testing.T) {
	for alg, v := range staticVectors {
		t.Run(alg, func(t *testing.T) {
			out := callMerkleVerify(t, merkleVerifyArgs{
				Leaf: v.leafA,
				Proof: []merkleProofNode{
					{Hash: v.leafB, Position: "right"},
					{Hash: v.cd, Position: "right"},
				},
				Root:          v.root,
				HashAlgorithm: alg,
			})
			if out["valid"] != true {
				t.Errorf("expected valid=true, computed_root=%v", out["computed_root"])
			}
			if out["computed_root"] != v.root {
				t.Errorf("computed_root=%v, want %v", out["computed_root"], v.root)
			}
		})
	}
}

func TestMerkleVerify_StaticVectors_SortedPairs(t *testing.T) {
	for alg, v := range staticVectors {
		t.Run(alg, func(t *testing.T) {
			out := callMerkleVerify(t, merkleVerifyArgs{
				Leaf:        v.leafA,
				SortedPairs: true,
				Proof: []merkleProofNode{
					{Hash: v.leafB},
					{Hash: v.cdS},
				},
				Root:          v.rootS,
				HashAlgorithm: alg,
			})
			if out["valid"] != true {
				t.Errorf("expected valid=true, computed_root=%v", out["computed_root"])
			}
			if out["computed_root"] != v.rootS {
				t.Errorf("computed_root=%v, want %v", out["computed_root"], v.rootS)
			}
		})
	}
}

func TestMerkleVerify_StaticVectors_SingleProofNode(t *testing.T) {
	// 2-leaf tree: root = hash(leafA || leafB). The ab/abS values in staticVectors
	// are exactly this root, so a single-node proof suffices.
	for alg, v := range staticVectors {
		t.Run(alg+"_explicit", func(t *testing.T) {
			out := callMerkleVerify(t, merkleVerifyArgs{
				Leaf:          v.leafA,
				Proof:         []merkleProofNode{{Hash: v.leafB, Position: "right"}},
				Root:          v.ab,
				HashAlgorithm: alg,
			})
			if out["valid"] != true {
				t.Errorf("expected valid=true, computed_root=%v", out["computed_root"])
			}
		})
		t.Run(alg+"_sorted", func(t *testing.T) {
			out := callMerkleVerify(t, merkleVerifyArgs{
				Leaf:          v.leafA,
				SortedPairs:   true,
				Proof:         []merkleProofNode{{Hash: v.leafB}},
				Root:          v.abS,
				HashAlgorithm: alg,
			})
			if out["valid"] != true {
				t.Errorf("expected valid=true, computed_root=%v", out["computed_root"])
			}
		})
	}
}

// --- explicit left/right mode ---

func TestMerkleVerify_ValidProof(t *testing.T) {
	leafA, leafB, _, _, _, cd, root := buildTree(t, "sha256", false)

	out := callMerkleVerify(t, merkleVerifyArgs{
		Leaf: hex.EncodeToString(leafA),
		Proof: []merkleProofNode{
			{Hash: hex.EncodeToString(leafB), Position: "right"},
			{Hash: hex.EncodeToString(cd), Position: "right"},
		},
		Root:          hex.EncodeToString(root),
		HashAlgorithm: "sha256",
	})

	if out["valid"] != true {
		t.Errorf("expected valid=true, got %v", out["valid"])
	}
}

func TestMerkleVerify_InvalidProof(t *testing.T) {
	leafA, leafB, _, _, _, _, root := buildTree(t, "sha256", false)
	wrongRoot := make([]byte, len(root))
	wrongRoot[0] ^= 0xff

	out := callMerkleVerify(t, merkleVerifyArgs{
		Leaf: hex.EncodeToString(leafA),
		Proof: []merkleProofNode{
			{Hash: hex.EncodeToString(leafB), Position: "right"},
		},
		Root:          hex.EncodeToString(wrongRoot),
		HashAlgorithm: "sha256",
	})

	if out["valid"] != false {
		t.Errorf("expected valid=false, got %v", out["valid"])
	}
}

func TestMerkleVerify_WrongProofPath(t *testing.T) {
	_, _, leafC, _, _, cd, root := buildTree(t, "sha256", false)

	// proof is intentionally wrong: cd is the parent of leafC+leafD, not a sibling
	leafD, _ := hashData([]byte("d"), "sha256")

	out := callMerkleVerify(t, merkleVerifyArgs{
		Leaf: hex.EncodeToString(leafC),
		Proof: []merkleProofNode{
			{Hash: hex.EncodeToString(leafD), Position: "right"},
			{Hash: hex.EncodeToString(cd), Position: "right"},
		},
		Root:          hex.EncodeToString(root),
		HashAlgorithm: "sha256",
	})

	if out["valid"] != false {
		t.Errorf("expected valid=false for wrong proof path")
	}
}

func TestMerkleVerify_LeafIsRoot(t *testing.T) {
	leaf, _ := hashData([]byte("only"), "sha256")

	out := callMerkleVerify(t, merkleVerifyArgs{
		Leaf:          hex.EncodeToString(leaf),
		Proof:         []merkleProofNode{},
		Root:          hex.EncodeToString(leaf),
		HashAlgorithm: "sha256",
	})

	if out["valid"] != true {
		t.Errorf("expected valid=true for single-leaf tree, got %v", out["valid"])
	}
}

func TestMerkleVerify_LeafIsRaw(t *testing.T) {
	leaf, _ := hashData([]byte("hello"), "sha256")

	out := callMerkleVerify(t, merkleVerifyArgs{
		Leaf:          "hello",
		LeafIsRaw:     true,
		Proof:         []merkleProofNode{},
		Root:          hex.EncodeToString(leaf),
		HashAlgorithm: "sha256",
	})

	if out["valid"] != true {
		t.Errorf("expected valid=true for raw leaf, got %v", out["valid"])
	}
}

// --- sorted pairs mode ---

func TestMerkleVerify_SortedPairs_ValidProof(t *testing.T) {
	leafA, leafB, _, _, _, cd, root := buildTree(t, "sha256", true)

	out := callMerkleVerify(t, merkleVerifyArgs{
		Leaf:        hex.EncodeToString(leafA),
		SortedPairs: true,
		Proof: []merkleProofNode{
			{Hash: hex.EncodeToString(leafB)},
			{Hash: hex.EncodeToString(cd)},
		},
		Root:          hex.EncodeToString(root),
		HashAlgorithm: "sha256",
	})

	if out["valid"] != true {
		t.Errorf("expected valid=true, got %v", out["valid"])
	}
}

func TestMerkleVerify_SortedPairs_Keccak256(t *testing.T) {
	leafA, leafB, _, _, _, cd, root := buildTree(t, "keccak256", true)

	out := callMerkleVerify(t, merkleVerifyArgs{
		Leaf:        hex.EncodeToString(leafA),
		SortedPairs: true,
		Proof: []merkleProofNode{
			{Hash: hex.EncodeToString(leafB)},
			{Hash: hex.EncodeToString(cd)},
		},
		Root:          hex.EncodeToString(root),
		HashAlgorithm: "keccak256",
	})

	if out["valid"] != true {
		t.Errorf("expected valid=true, got %v", out["valid"])
	}
}

// --- error cases ---

func TestMerkleVerify_InvalidLeafHex(t *testing.T) {
	result, _, _ := handleMerkleVerify(context.Background(), &mcp.CallToolRequest{}, merkleVerifyArgs{
		Leaf:  "not-hex",
		Root:  "aabbcc",
		Proof: []merkleProofNode{},
	})
	if !result.IsError {
		t.Error("expected error result for invalid leaf hex")
	}
}

func TestMerkleVerify_InvalidRootHex(t *testing.T) {
	leaf, _ := hashData([]byte("x"), "sha256")
	result, _, _ := handleMerkleVerify(context.Background(), &mcp.CallToolRequest{}, merkleVerifyArgs{
		Leaf:  hex.EncodeToString(leaf),
		Root:  "not-hex",
		Proof: []merkleProofNode{},
	})
	if !result.IsError {
		t.Error("expected error result for invalid root hex")
	}
}

func TestMerkleVerify_InvalidProofNodeHex(t *testing.T) {
	leaf, _ := hashData([]byte("x"), "sha256")
	root, _ := hashData([]byte("x"), "sha256")
	result, _, _ := handleMerkleVerify(context.Background(), &mcp.CallToolRequest{}, merkleVerifyArgs{
		Leaf: hex.EncodeToString(leaf),
		Root: hex.EncodeToString(root),
		Proof: []merkleProofNode{
			{Hash: "not-hex", Position: "right"},
		},
	})
	if !result.IsError {
		t.Error("expected error result for invalid proof node hex")
	}
}

func TestMerkleVerify_InvalidPosition(t *testing.T) {
	leaf, _ := hashData([]byte("x"), "sha256")
	root, _ := hashData([]byte("x"), "sha256")
	sibling, _ := hashData([]byte("y"), "sha256")
	result, _, _ := handleMerkleVerify(context.Background(), &mcp.CallToolRequest{}, merkleVerifyArgs{
		Leaf: hex.EncodeToString(leaf),
		Root: hex.EncodeToString(root),
		Proof: []merkleProofNode{
			{Hash: hex.EncodeToString(sibling), Position: "middle"},
		},
	})
	if !result.IsError {
		t.Error("expected error result for invalid position")
	}
}

func TestMerkleVerify_StepsReturned(t *testing.T) {
	leafA, leafB, _, _, _, cd, root := buildTree(t, "sha256", false)

	out := callMerkleVerify(t, merkleVerifyArgs{
		Leaf: hex.EncodeToString(leafA),
		Proof: []merkleProofNode{
			{Hash: hex.EncodeToString(leafB), Position: "right"},
			{Hash: hex.EncodeToString(cd), Position: "right"},
		},
		Root:          hex.EncodeToString(root),
		HashAlgorithm: "sha256",
	})

	steps, ok := out["steps"].([]any)
	if !ok {
		t.Fatalf("expected steps array, got %T", out["steps"])
	}
	if len(steps) != 2 {
		t.Errorf("expected 2 steps, got %d", len(steps))
	}
}

// --- end-to-end JSON tests (exercises full MCP deserialisation path) ---

func TestMerkleVerify_E2E_ExplicitPositions(t *testing.T) {
	cs := newTestServer(t)
	v := staticVectors["sha256"]

	res, err := cs.CallTool(context.Background(), &mcp.CallToolParams{
		Name: "merkle_verify",
		Arguments: map[string]any{
			"leaf": v.leafA,
			"proof": []map[string]any{
				{"hash": v.leafB, "position": "right"},
				{"hash": v.cd, "position": "right"},
			},
			"root":           v.root,
			"hash_algorithm": "sha256",
		},
	})
	if err != nil {
		t.Fatalf("CallTool: %v", err)
	}
	if res.IsError {
		t.Fatalf("tool error: %v", res.Content)
	}
	var out map[string]any
	if err := json.Unmarshal([]byte(res.Content[0].(*mcp.TextContent).Text), &out); err != nil {
		t.Fatalf("unmarshal: %v", err)
	}
	if out["valid"] != true {
		t.Errorf("expected valid=true, got %v (computed_root=%v)", out["valid"], out["computed_root"])
	}
	if out["computed_root"] != v.root {
		t.Errorf("computed_root=%v, want %v", out["computed_root"], v.root)
	}
}

func TestMerkleVerify_E2E_SortedPairs(t *testing.T) {
	cs := newTestServer(t)
	v := staticVectors["sha256"]

	res, err := cs.CallTool(context.Background(), &mcp.CallToolParams{
		Name: "merkle_verify",
		Arguments: map[string]any{
			"leaf":         v.leafA,
			"sorted_pairs": true,
			"proof": []map[string]any{
				{"hash": v.leafB},
				{"hash": v.cdS},
			},
			"root":           v.rootS,
			"hash_algorithm": "sha256",
		},
	})
	if err != nil {
		t.Fatalf("CallTool: %v", err)
	}
	if res.IsError {
		t.Fatalf("tool error: %s", res.Content[0].(*mcp.TextContent).Text)
	}
	var out map[string]any
	if err := json.Unmarshal([]byte(res.Content[0].(*mcp.TextContent).Text), &out); err != nil {
		t.Fatalf("unmarshal: %v", err)
	}
	if out["valid"] != true {
		t.Errorf("expected valid=true, got %v (computed_root=%v)", out["valid"], out["computed_root"])
	}
}

func TestMerkleVerify_E2E_MixedPositions(t *testing.T) {
	cs := newTestServer(t)
	v := static16LeafLeaf5Vectors["sha256"]

	proof := make([]map[string]any, len(v.proof))
	for i, node := range v.proof {
		proof[i] = map[string]any{"hash": node.Hash, "position": node.Position}
	}

	res, err := cs.CallTool(context.Background(), &mcp.CallToolParams{
		Name: "merkle_verify",
		Arguments: map[string]any{
			"leaf":           v.leaf,
			"proof":          proof,
			"root":           v.root,
			"hash_algorithm": "sha256",
		},
	})
	if err != nil {
		t.Fatalf("CallTool: %v", err)
	}
	if res.IsError {
		t.Fatalf("tool error: %v", res.Content)
	}
	var out map[string]any
	if err := json.Unmarshal([]byte(res.Content[0].(*mcp.TextContent).Text), &out); err != nil {
		t.Fatalf("unmarshal: %v", err)
	}
	if out["valid"] != true {
		t.Errorf("expected valid=true, got %v (computed_root=%v)", out["valid"], out["computed_root"])
	}
}

func TestMerkleVerify_E2E_RawJSON_MultiLayerProof(t *testing.T) {
	cs := newTestServer(t)

	res, err := cs.CallTool(context.Background(), &mcp.CallToolParams{
		Name:      "merkle_verify",
		Arguments: rawJSON4DeepProof,
	})
	if err != nil {
		t.Fatalf("CallTool: %v", err)
	}
	if res.IsError {
		t.Fatalf("tool error: %s", res.Content[0].(*mcp.TextContent).Text)
	}
	var out map[string]any
	if err := json.Unmarshal([]byte(res.Content[0].(*mcp.TextContent).Text), &out); err != nil {
		t.Fatalf("unmarshal: %v", err)
	}
	if out["valid"] != true {
		t.Errorf("expected valid=true, got %v (computed_root=%v)", out["valid"], out["computed_root"])
	}
	steps, ok := out["steps"].([]any)
	if !ok || len(steps) != 4 {
		t.Errorf("expected 4 steps, got %v", out["steps"])
	}
}

func TestMerkleVerify_E2E_RawTextInput(t *testing.T) {
	cs := newTestServer(t)

	res, err := cs.CallTool(context.Background(), &mcp.CallToolParams{
		Name:      "merkle_verify",
		Arguments: rawJSONRawTextInput,
	})
	if err != nil {
		t.Fatalf("CallTool: %v", err)
	}
	if res.IsError {
		t.Fatalf("tool error: %s", res.Content[0].(*mcp.TextContent).Text)
	}
	var out map[string]any
	if err := json.Unmarshal([]byte(res.Content[0].(*mcp.TextContent).Text), &out); err != nil {
		t.Fatalf("unmarshal: %v", err)
	}
	if out["valid"] != true {
		t.Errorf("expected valid=true, got %v (computed_root=%v)", out["valid"], out["computed_root"])
	}
}

func TestMerkleVerify_E2E_RawJSON_InvalidProof(t *testing.T) {
	cs := newTestServer(t)

	res, err := cs.CallTool(context.Background(), &mcp.CallToolParams{
		Name:      "merkle_verify",
		Arguments: rawJSONInvalidProof,
	})
	if err != nil {
		t.Fatalf("CallTool: %v", err)
	}
	if res.IsError {
		t.Fatalf("tool error: %s", res.Content[0].(*mcp.TextContent).Text)
	}
	var out map[string]any
	if err := json.Unmarshal([]byte(res.Content[0].(*mcp.TextContent).Text), &out); err != nil {
		t.Fatalf("unmarshal: %v", err)
	}
	if out["valid"] != false {
		t.Errorf("expected valid=false, got %v (computed_root=%v)", out["valid"], out["computed_root"])
	}
}

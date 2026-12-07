package tools

import (
	"context"
	"encoding/hex"
	"fmt"
	"os"
	"strings"
	"time"

	"github.com/Samyoul/mcp-cypher-kit/tools/crypto"
	"github.com/Samyoul/mcp-cypher-kit/tools/keybackends"
	"github.com/Samyoul/mcp-cypher-kit/tools/keys"
	"github.com/Samyoul/mcp-cypher-kit/tools/toolhelp"

	"github.com/modelcontextprotocol/go-sdk/mcp"
)

// --- key_register / key_list / key_remove ---

type keyRegisterArgs struct {
	Name        string `json:"name"                  jsonschema:"key name (1-64 chars: letters, numbers, hyphens, underscores)"`
	Type        string `json:"type"                  jsonschema:"key backend: gpg, ssh-agent, keychain, or env"`
	Ref         string `json:"ref"                   jsonschema:"key reference (fingerprint, comment, or env var name)"`
	Description string `json:"description,omitempty" jsonschema:"optional human-readable description"`
}

func handleKeyRegister(_ context.Context, _ *mcp.CallToolRequest, args keyRegisterArgs) (*mcp.CallToolResult, any, error) {
	action, err := keys.RegisterKey(args.Name, args.Type, args.Ref, args.Description)
	if err != nil {
		return toolhelp.ErrResult(err.Error())
	}
	result := map[string]any{
		"action": action,
		"name":   args.Name,
		"ref":    args.Ref,
	}
	if backend, err := keybackends.AdapterFor(args.Type); err == nil {
		if ai, ok := backend.(keybackends.AlgorithmInspector); ok {
			if w := keybackends.AdvisoryWarningForAlgorithm(ai.KeyAlgorithm(args.Ref)); w != "" {
				result["advisory_warning"] = w
			}
		}
	}
	return toolhelp.TextResult(result)
}

type keyRemoveArgs struct {
	Name string `json:"name" jsonschema:"name of the key to remove"`
}

func handleKeyRemove(_ context.Context, _ *mcp.CallToolRequest, args keyRemoveArgs) (*mcp.CallToolResult, any, error) {
	if err := keys.RemoveKey(args.Name); err != nil {
		return toolhelp.ErrResult(err.Error())
	}
	return toolhelp.TextResult(map[string]any{
		"action": "removed",
		"name":   args.Name,
	})
}

func handleKeyList(_ context.Context, _ *mcp.CallToolRequest, _ struct{}) (*mcp.CallToolResult, any, error) {
	reg, err := keys.ListKeys()
	if err != nil {
		return toolhelp.ErrResult(err.Error())
	}
	type keyEntry struct {
		Name        string `json:"name"`
		Type        string `json:"type"`
		Ref         string `json:"ref"`
		Description string `json:"description,omitempty"`
		AddedAt     string `json:"added_at"`
	}
	list := make([]keyEntry, 0, len(reg))
	for name, e := range reg {
		list = append(list, keyEntry{
			Name:        name,
			Type:        e.Type,
			Ref:         e.Ref,
			Description: e.Description,
			AddedAt:     e.AddedAt,
		})
	}
	return toolhelp.TextResult(map[string]any{
		"count": len(list),
		"keys":  list,
	})
}

type keyExportArgs struct {
	KeyName string `json:"key_name" jsonschema:"registered key name"`
}

func handleKeyExport(_ context.Context, _ *mcp.CallToolRequest, args keyExportArgs) (*mcp.CallToolResult, any, error) {
	if args.KeyName == "" {
		return toolhelp.ErrResult("key_name is required")
	}
	pubkey, format, keyType, err := keys.ExportPublicKey(args.KeyName)
	if err != nil {
		return toolhelp.ErrResult(err.Error())
	}
	return toolhelp.TextResult(map[string]any{
		"key_name":   args.KeyName,
		"key_type":   keyType,
		"format":     format,
		"public_key": pubkey,
	})
}

func registerKeyRegistry(s *mcp.Server) {
	mcp.AddTool(s, &mcp.Tool{
		Name:        "key_register",
		Description: "Register or update a named key in the local key registry. Supported backends: gpg (fingerprint ref), ssh-agent (key comment ref), keychain (macOS Keychain label ref), env (env var name ref). Returns action=registered or action=updated.",
	}, handleKeyRegister)
	mcp.AddTool(s, &mcp.Tool{
		Name:        "key_list",
		Description: "List all keys registered in the local key registry.",
	}, handleKeyList)
	mcp.AddTool(s, &mcp.Tool{
		Name:        "key_remove",
		Description: "Remove a named key from the local key registry.",
	}, handleKeyRemove)
	mcp.AddTool(s, &mcp.Tool{
		Name:        "key_export",
		Description: "Export the public key material for a registered key in a format accepted by file_verify. GPG keys return a PGP public key block (format=pgp); env and ssh-agent keys return a PKIX PEM public key (format=pem). Pass the public_key value directly to file_verify as public_key_pem.",
	}, handleKeyExport)
}

// --- key_sign / key_verify / key_encrypt / key_decrypt ---

type keySignArgs struct {
	KeyName  string `json:"key_name"           jsonschema:"registered key name"`
	Data     string `json:"data"               jsonschema:"data to sign"`
	Encoding string `json:"encoding,omitempty" jsonschema:"encoding of data: hex or base64 (omit for raw string)"`
}

func handleKeySign(_ context.Context, _ *mcp.CallToolRequest, args keySignArgs) (*mcp.CallToolResult, any, error) {
	data, err := toolhelp.DecodeData(args.Data, args.Encoding)
	if err != nil {
		return toolhelp.ErrResult(fmt.Sprintf("invalid data: %v", err))
	}
	sig, keyType, algorithm, err := keys.Sign(args.KeyName, data)
	if err != nil {
		return toolhelp.ErrResult(err.Error())
	}
	result := map[string]any{
		"signature": hex.EncodeToString(sig),
		"key_type":  keyType,
	}
	if w := keybackends.AdvisoryWarningForAlgorithm(algorithm); w != "" {
		result["advisory_warning"] = w
	}
	return toolhelp.TextResult(result)
}

type keyVerifyArgs struct {
	KeyName   string `json:"key_name"           jsonschema:"registered key name"`
	Data      string `json:"data"               jsonschema:"data that was signed"`
	Signature string `json:"signature"          jsonschema:"hex-encoded signature to verify"`
	Encoding  string `json:"encoding,omitempty" jsonschema:"encoding of data: hex or base64 (omit for raw string)"`
}

func handleKeyVerify(_ context.Context, _ *mcp.CallToolRequest, args keyVerifyArgs) (*mcp.CallToolResult, any, error) {
	data, err := toolhelp.DecodeData(args.Data, args.Encoding)
	if err != nil {
		return toolhelp.ErrResult(fmt.Sprintf("invalid data: %v", err))
	}
	sig, err := hex.DecodeString(args.Signature)
	if err != nil {
		return toolhelp.ErrResult(fmt.Sprintf("invalid signature hex: %v", err))
	}
	ok, keyType, err := keys.Verify(args.KeyName, data, sig)
	if err != nil {
		return toolhelp.ErrResult(err.Error())
	}
	return toolhelp.TextResult(map[string]any{
		"verified": ok,
		"key_type": keyType,
	})
}

type keyEncryptArgs struct {
	KeyName  string `json:"key_name"           jsonschema:"registered key name"`
	Data     string `json:"data"               jsonschema:"plaintext to encrypt"`
	Encoding string `json:"encoding,omitempty" jsonschema:"output encoding for ciphertext: hex (default) or base64"`
}

func handleKeyEncrypt(_ context.Context, _ *mcp.CallToolRequest, args keyEncryptArgs) (*mcp.CallToolResult, any, error) {
	ciphertext, keyType, err := keys.Encrypt(args.KeyName, []byte(args.Data))
	if err != nil {
		return toolhelp.ErrResult(err.Error())
	}
	outEncoding := args.Encoding
	if outEncoding == "" {
		outEncoding = "hex"
	}
	encoded, err := toolhelp.EncodeData(ciphertext, outEncoding)
	if err != nil {
		return toolhelp.ErrResult(err.Error())
	}
	return toolhelp.TextResult(map[string]any{
		"ciphertext": encoded,
		"key_type":   keyType,
	})
}

type keyDecryptArgs struct {
	KeyName    string `json:"key_name"           jsonschema:"registered key name"`
	Ciphertext string `json:"ciphertext"         jsonschema:"encoded ciphertext to decrypt"`
	Encoding   string `json:"encoding,omitempty" jsonschema:"encoding of ciphertext: hex (default) or base64"`
}

func handleKeyDecrypt(_ context.Context, _ *mcp.CallToolRequest, args keyDecryptArgs) (*mcp.CallToolResult, any, error) {
	inEncoding := args.Encoding
	if inEncoding == "" {
		inEncoding = "hex"
	}
	ciphertext, err := toolhelp.DecodeData(args.Ciphertext, inEncoding)
	if err != nil {
		return toolhelp.ErrResult(fmt.Sprintf("invalid ciphertext: %v", err))
	}
	plaintext, keyType, err := keys.Decrypt(args.KeyName, ciphertext)
	if err != nil {
		return toolhelp.ErrResult(err.Error())
	}
	return toolhelp.TextResult(map[string]any{
		"plaintext": string(plaintext),
		"key_type":  keyType,
	})
}

func registerKeyOps(s *mcp.Server) {
	mcp.AddTool(s, &mcp.Tool{
		Name:        "key_sign",
		Description: "Sign data with a registered key. Returns a hex-encoded signature.",
	}, handleKeySign)
	mcp.AddTool(s, &mcp.Tool{
		Name:        "key_verify",
		Description: "Verify a hex-encoded signature against data using a registered key.",
	}, handleKeyVerify)
	mcp.AddTool(s, &mcp.Tool{
		Name:        "key_encrypt",
		Description: "Encrypt plaintext with a registered key. Returns encoded ciphertext (hex by default, or base64 if specified).",
	}, handleKeyEncrypt)
	mcp.AddTool(s, &mcp.Tool{
		Name:        "key_decrypt",
		Description: "Decrypt encoded ciphertext with a registered key. Returns the plaintext as a string.",
	}, handleKeyDecrypt)
}

// --- key_discover ---

type keyDiscoverArgs struct {
	Sources []string `json:"sources,omitempty" jsonschema:"sources to query: gpg, ssh-agent, keychain; defaults to all three"`
}

func handleKeyDiscover(_ context.Context, _ *mcp.CallToolRequest, args keyDiscoverArgs) (*mcp.CallToolResult, any, error) {
	discovered, checked, skipped := keys.Discover(args.Sources)
	return toolhelp.TextResult(map[string]any{
		"discovered": discovered,
		"count":      len(discovered),
		"checked":    checked,
		"skipped":    skipped,
	})
}

func registerKeyDiscover(s *mcp.Server) {
	mcp.AddTool(s, &mcp.Tool{
		Name:        "key_discover",
		Description: "Discover available cryptographic keys from local sources (gpg keyring, ssh-agent, macOS Keychain). Sources that are unavailable are reported in the skipped field.",
	}, handleKeyDiscover)
}

// --- file_sign / file_verify ---

type fileSignArgs struct {
	Path          string `json:"path"                     jsonschema:"path to the file to sign"`
	KeyName       string `json:"key_name"                 jsonschema:"registered key name"`
	HashAlgorithm string `json:"hash_algorithm,omitempty" jsonschema:"hash algorithm: sha256 (default), sha512, keccak256, blake2b256"`
	Sidecar       bool   `json:"sidecar,omitempty"        jsonschema:"write a .sig.yaml sidecar file next to the signed file containing the hash, signature, and public key"`
}

func handleFileSign(_ context.Context, _ *mcp.CallToolRequest, args fileSignArgs) (*mcp.CallToolResult, any, error) {
	if args.Path == "" {
		return toolhelp.ErrResult("path is required")
	}
	if args.KeyName == "" {
		return toolhelp.ErrResult("key_name is required")
	}

	data, err := os.ReadFile(args.Path)
	if err != nil {
		return toolhelp.ErrResult(fmt.Sprintf("could not read file: %v", err))
	}

	alg := args.HashAlgorithm
	if alg == "" {
		alg = "sha256"
	}

	digest, err := crypto.HashData(data, alg)
	if err != nil {
		return toolhelp.ErrResult(err.Error())
	}

	sig, keyType, algorithm, err := keys.Sign(args.KeyName, digest)
	if err != nil {
		return toolhelp.ErrResult(err.Error())
	}

	result := map[string]any{
		"path":           args.Path,
		"hash_algorithm": alg,
		"hash":           hex.EncodeToString(digest),
		"signature":      hex.EncodeToString(sig),
		"key_type":       keyType,
	}
	if w := keybackends.AdvisoryWarningForAlgorithm(algorithm); w != "" {
		result["advisory_warning"] = w
	}

	if args.Sidecar {
		pubkey, _, _, err := keys.ExportPublicKey(args.KeyName)
		if err != nil {
			return toolhelp.ErrResult(fmt.Sprintf("could not export public key for sidecar: %v", err))
		}
		sc := sidecarFile{
			File:          args.Path,
			HashAlgorithm: alg,
			Hash:          hex.EncodeToString(digest),
			Signature:     hex.EncodeToString(sig),
			KeyType:       keyType,
			KeyName:       args.KeyName,
			SignedAt:      time.Now().UTC().Format(time.RFC3339),
			PublicKey:     pubkey,
		}
		sp := sidecarPath(args.Path)
		if err := writeSidecar(sp, sc); err != nil {
			return toolhelp.ErrResult(err.Error())
		}
		result["sidecar_path"] = sp
	}

	return toolhelp.TextResult(result)
}

type fileVerifyArgs struct {
	Path          string `json:"path"                       jsonschema:"path to the file to verify"`
	PublicKeyPEM  string `json:"public_key_pem,omitempty"   jsonschema:"PEM-encoded public key (PUBLIC KEY or RSA PUBLIC KEY block) or a PGP public key block (-----BEGIN PGP PUBLIC KEY BLOCK-----); required unless sidecar=true or sidecar_path is set"`
	Hash          string `json:"hash,omitempty"             jsonschema:"expected hex-encoded file hash from file_sign; required unless sidecar=true or sidecar_path is set"`
	Signature     string `json:"signature,omitempty"        jsonschema:"hex-encoded signature from file_sign; required unless sidecar=true or sidecar_path is set"`
	HashAlgorithm string `json:"hash_algorithm,omitempty"   jsonschema:"hash algorithm used when signing: sha256 (default), sha512, keccak256, blake2b256"`
	Sidecar       bool   `json:"sidecar,omitempty"          jsonschema:"read hash, signature, and public key from the .sig.yaml sidecar file next to path instead of providing them explicitly"`
	SidecarPath   string `json:"sidecar_path,omitempty"     jsonschema:"explicit path to the sidecar file; use instead of sidecar=true when the sidecar has been renamed or stored elsewhere"`
}

func handleFileVerify(_ context.Context, _ *mcp.CallToolRequest, args fileVerifyArgs) (*mcp.CallToolResult, any, error) {
	if args.Path == "" {
		return toolhelp.ErrResult("path is required")
	}

	if args.Sidecar || args.SidecarPath != "" {
		sp := args.SidecarPath
		if sp == "" {
			sp = sidecarPath(args.Path)
		}
		sc, err := readSidecar(sp)
		if err != nil {
			return toolhelp.ErrResult(err.Error())
		}
		if sc.File != args.Path {
			return toolhelp.ErrResult(fmt.Sprintf("sidecar file field %q does not match path %q", sc.File, args.Path))
		}
		args.PublicKeyPEM = sc.PublicKey
		args.Hash = sc.Hash
		args.Signature = sc.Signature
		if args.HashAlgorithm == "" {
			args.HashAlgorithm = sc.HashAlgorithm
		}
	}

	if args.PublicKeyPEM == "" {
		return toolhelp.ErrResult("public_key_pem is required (or use sidecar=true)")
	}
	if args.Hash == "" {
		return toolhelp.ErrResult("hash is required (or use sidecar=true)")
	}
	if args.Signature == "" {
		return toolhelp.ErrResult("signature is required (or use sidecar=true)")
	}

	data, err := os.ReadFile(args.Path)
	if err != nil {
		return toolhelp.ErrResult(fmt.Sprintf("could not read file: %v", err))
	}

	alg := args.HashAlgorithm
	if alg == "" {
		alg = "sha256"
	}

	digest, err := crypto.HashData(data, alg)
	if err != nil {
		return toolhelp.ErrResult(err.Error())
	}

	computedHash := hex.EncodeToString(digest)
	hashMatch := computedHash == args.Hash

	sig, err := hex.DecodeString(args.Signature)
	if err != nil {
		return toolhelp.ErrResult(fmt.Sprintf("invalid signature hex: %v", err))
	}

	var sigOK bool
	if strings.HasPrefix(args.PublicKeyPEM, "-----BEGIN PGP PUBLIC KEY BLOCK-----") {
		sigOK, err = keybackends.VerifyWithOpenPGP(args.PublicKeyPEM, digest, sig)
	} else {
		sigOK, err = keybackends.VerifyWithPEM(args.PublicKeyPEM, digest, sig)
	}
	if err != nil {
		return toolhelp.ErrResult(err.Error())
	}

	return toolhelp.TextResult(map[string]any{
		"path":            args.Path,
		"hash_algorithm":  alg,
		"computed_hash":   computedHash,
		"hash_match":      hashMatch,
		"signature_valid": sigOK,
		"verified":        hashMatch && sigOK,
	})
}

func registerFileSig(s *mcp.Server) {
	mcp.AddTool(s, &mcp.Tool{
		Name:        "file_sign",
		Description: "Hash a file and sign the digest with a registered key in a single operation. Returns the hex-encoded hash and signature. Set sidecar=true to also write a <path>.sig.yaml file containing the hash, signature, and exported public key so file_verify can verify with no extra arguments. Hash algorithm defaults to sha256; also supports sha512, keccak256, and blake2b256.",
	}, handleFileSign)
	mcp.AddTool(s, &mcp.Tool{
		Name:        "file_verify",
		Description: "Verify a file against a hash and signature produced by file_sign. Recomputes the file hash, checks it matches the expected hash, and verifies the signature. Returns hash_match, signature_valid, and a combined verified field. Set sidecar=true to read the hash, signature, and public key from the <path>.sig.yaml sidecar file instead of providing them explicitly; or set sidecar_path to an explicit sidecar file path (useful when the sidecar has been renamed or stored in a different location). Accepts standard PEM public keys (RSA, ECDSA, Ed25519) or PGP public key blocks for OpenPGP signatures.",
	}, handleFileVerify)
}

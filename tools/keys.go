package tools

import (
	"context"
	"encoding/hex"
	"fmt"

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
	return toolhelp.TextResult(map[string]any{
		"action": action,
		"name":   args.Name,
		"ref":    args.Ref,
	})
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
	sig, keyType, err := keys.Sign(args.KeyName, data)
	if err != nil {
		return toolhelp.ErrResult(err.Error())
	}
	return toolhelp.TextResult(map[string]any{
		"signature": hex.EncodeToString(sig),
		"key_type":  keyType,
	})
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

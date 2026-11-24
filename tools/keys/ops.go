package keys

import (
	"context"
	"fmt"

	"github.com/Samyoul/mcp-cypher-kit/tools/keyadapters"
	"github.com/Samyoul/mcp-cypher-kit/tools/toolhelp"
	"github.com/modelcontextprotocol/go-sdk/mcp"
)

type keySignArgs struct {
	KeyName  string `json:"key_name"           jsonschema:"name of the registered key to sign with"`
	Data     string `json:"data"               jsonschema:"data to sign"`
	Encoding string `json:"encoding,omitempty" jsonschema:"encoding of data input and signature output: hex, base64, or empty for raw string"`
}

type keyVerifyArgs struct {
	KeyName   string `json:"key_name"           jsonschema:"name of the registered key to verify with"`
	Data      string `json:"data"               jsonschema:"original data that was signed"`
	Signature string `json:"signature"          jsonschema:"signature to verify"`
	Encoding  string `json:"encoding,omitempty" jsonschema:"encoding of data and signature: hex, base64, or empty for raw string"`
}

type keyEncryptArgs struct {
	KeyName  string `json:"key_name"           jsonschema:"name of the registered key to encrypt with"`
	Data     string `json:"data"               jsonschema:"plaintext to encrypt (raw string)"`
	Encoding string `json:"encoding,omitempty" jsonschema:"encoding for the ciphertext output: hex, base64, or empty for raw string"`
}

type keyDecryptArgs struct {
	KeyName    string `json:"key_name"           jsonschema:"name of the registered key to decrypt with"`
	Ciphertext string `json:"ciphertext"         jsonschema:"ciphertext to decrypt"`
	Encoding   string `json:"encoding,omitempty" jsonschema:"encoding of ciphertext input: hex, base64, or empty for raw string"`
}

func resolveAdapter(name string) (keyadapters.Adapter, keyEntry, error) {
	reg, err := loadRegistry()
	if err != nil {
		return nil, keyEntry{}, err
	}
	entry, ok := reg.Keys[name]
	if !ok {
		return nil, keyEntry{}, fmt.Errorf("no key registered with name %q", name)
	}
	backend, err := keyadapters.AdapterFor(entry.Type)
	if err != nil {
		return nil, keyEntry{}, err
	}
	return backend, entry, nil
}

func handleKeySign(_ context.Context, _ *mcp.CallToolRequest, args keySignArgs) (*mcp.CallToolResult, any, error) {
	backend, entry, err := resolveAdapter(args.KeyName)
	if err != nil {
		return toolhelp.ErrResult(err.Error())
	}
	data, err := toolhelp.DecodeData(args.Data, args.Encoding)
	if err != nil {
		return toolhelp.ErrResult(fmt.Sprintf("invalid data encoding: %v", err))
	}
	sig, err := backend.Sign(entry.Ref, data)
	if err != nil {
		return toolhelp.ErrResult(fmt.Sprintf("sign failed: %v", err))
	}
	encoded, err := toolhelp.EncodeData(sig, args.Encoding)
	if err != nil {
		return toolhelp.ErrResult(fmt.Sprintf("could not encode signature: %v", err))
	}
	return toolhelp.TextResult(map[string]any{
		"key_name":  args.KeyName,
		"key_type":  entry.Type,
		"signature": encoded,
	})
}

func handleKeyVerify(_ context.Context, _ *mcp.CallToolRequest, args keyVerifyArgs) (*mcp.CallToolResult, any, error) {
	backend, entry, err := resolveAdapter(args.KeyName)
	if err != nil {
		return toolhelp.ErrResult(err.Error())
	}
	data, err := toolhelp.DecodeData(args.Data, args.Encoding)
	if err != nil {
		return toolhelp.ErrResult(fmt.Sprintf("invalid data encoding: %v", err))
	}
	sig, err := toolhelp.DecodeData(args.Signature, args.Encoding)
	if err != nil {
		return toolhelp.ErrResult(fmt.Sprintf("invalid signature encoding: %v", err))
	}
	ok, err := backend.Verify(entry.Ref, data, sig)
	if err != nil {
		return toolhelp.ErrResult(fmt.Sprintf("verify failed: %v", err))
	}
	return toolhelp.TextResult(map[string]any{
		"key_name": args.KeyName,
		"key_type": entry.Type,
		"verified": ok,
	})
}

func handleKeyEncrypt(_ context.Context, _ *mcp.CallToolRequest, args keyEncryptArgs) (*mcp.CallToolResult, any, error) {
	backend, entry, err := resolveAdapter(args.KeyName)
	if err != nil {
		return toolhelp.ErrResult(err.Error())
	}
	ciphertext, err := backend.Encrypt(entry.Ref, []byte(args.Data))
	if err != nil {
		return toolhelp.ErrResult(fmt.Sprintf("encrypt failed: %v", err))
	}
	encoded, err := toolhelp.EncodeData(ciphertext, args.Encoding)
	if err != nil {
		return toolhelp.ErrResult(fmt.Sprintf("could not encode ciphertext: %v", err))
	}
	return toolhelp.TextResult(map[string]any{
		"key_name":   args.KeyName,
		"key_type":   entry.Type,
		"ciphertext": encoded,
	})
}

func handleKeyDecrypt(_ context.Context, _ *mcp.CallToolRequest, args keyDecryptArgs) (*mcp.CallToolResult, any, error) {
	backend, entry, err := resolveAdapter(args.KeyName)
	if err != nil {
		return toolhelp.ErrResult(err.Error())
	}
	ciphertext, err := toolhelp.DecodeData(args.Ciphertext, args.Encoding)
	if err != nil {
		return toolhelp.ErrResult(fmt.Sprintf("invalid ciphertext encoding: %v", err))
	}
	plaintext, err := backend.Decrypt(entry.Ref, ciphertext)
	if err != nil {
		return toolhelp.ErrResult(fmt.Sprintf("decrypt failed: %v", err))
	}
	return toolhelp.TextResult(map[string]any{
		"key_name":  args.KeyName,
		"key_type":  entry.Type,
		"plaintext": string(plaintext),
	})
}

func registerKeyOps(s *mcp.Server) {
	mcp.AddTool(s, &mcp.Tool{
		Name:        "key_sign",
		Description: "Sign data using a registered key. Delegates to the native handler (gpg, ssh-agent, env). Signature format depends on key type: ASN.1 DER for env ECDSA/RSA, raw bytes for env Ed25519, ASCII-armored PGP for gpg, SSH wire format for ssh-agent.",
	}, handleKeySign)

	mcp.AddTool(s, &mcp.Tool{
		Name:        "key_verify",
		Description: "Verify a signature using a registered key. Delegates to the native handler. Signature must be in the format produced by key_sign for the same key type.",
	}, handleKeyVerify)

	mcp.AddTool(s, &mcp.Tool{
		Name:        "key_encrypt",
		Description: "Encrypt data using a registered key. Supported by gpg (recipient encryption) and env with RSA keys. Not supported by ssh-agent. Plaintext is always a raw string; use encoding to specify ciphertext output format.",
	}, handleKeyEncrypt)

	mcp.AddTool(s, &mcp.Tool{
		Name:        "key_decrypt",
		Description: "Decrypt data using a registered key. Supported by gpg and env with RSA keys. Not supported by ssh-agent. Use encoding to specify ciphertext input format; plaintext is always returned as a raw string.",
	}, handleKeyDecrypt)
}

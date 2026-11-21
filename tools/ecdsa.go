package tools

import (
	"context"
	"crypto/ecdsa"
	"crypto/rand"
	"crypto/x509"
	"encoding/asn1"
	"encoding/pem"
	"fmt"
	"math/big"

	"github.com/modelcontextprotocol/go-sdk/mcp"
)

type ecdsaSignature struct {
	R, S *big.Int
}

// ecdsa_verify --------------------------------------------------------------

type ecdsaVerifyArgs struct {
	Data              string `json:"data" jsonschema:"description=the original signed data"`
	DataEncoding      string `json:"data_encoding,omitempty" jsonschema:"description=encoding of data if binary: hex or base64"`
	Signature         string `json:"signature" jsonschema:"description=DER-encoded signature as hex or base64"`
	SignatureEncoding string `json:"signature_encoding,omitempty" jsonschema:"description=encoding of signature: hex (default) or base64"`
	PublicKeyPEM      string `json:"public_key_pem" jsonschema:"description=PEM-encoded ECDSA public key"`
	Hash              string `json:"hash,omitempty" jsonschema:"description=hash algorithm: sha256 (default), sha384, sha512, keccak256"`
}

func handleECDSAVerify(_ context.Context, _ *mcp.CallToolRequest, args ecdsaVerifyArgs) (*mcp.CallToolResult, any, error) {
	dataBytes, err := decodeData(args.Data, args.DataEncoding)
	if err != nil {
		return errResult(fmt.Sprintf("invalid data: %v", err))
	}

	sigEncoding := args.SignatureEncoding
	if sigEncoding == "" {
		sigEncoding = "hex"
	}
	sigBytes, err := decodeData(args.Signature, sigEncoding)
	if err != nil {
		return errResult(fmt.Sprintf("invalid signature: %v", err))
	}

	pubKey, err := parseECPublicKeyPEM(args.PublicKeyPEM)
	if err != nil {
		return errResult(fmt.Sprintf("invalid public key: %v", err))
	}

	hashAlg := args.Hash
	if hashAlg == "" {
		hashAlg = "sha256"
	}
	digest, err := hashData(dataBytes, hashAlg)
	if err != nil {
		return errResult(err.Error())
	}

	var sig ecdsaSignature
	if _, err := asn1.Unmarshal(sigBytes, &sig); err != nil {
		return errResult(fmt.Sprintf("failed to parse DER signature: %v", err))
	}

	valid := ecdsa.Verify(pubKey, digest, sig.R, sig.S)

	return textResult(map[string]any{
		"valid":     valid,
		"curve":     pubKey.Curve.Params().Name,
		"hash_used": hashAlg,
	})
}

// ecdsa_sign ----------------------------------------------------------------

type ecdsaSignArgs struct {
	Data           string `json:"data" jsonschema:"description=data to sign"`
	DataEncoding   string `json:"data_encoding,omitempty" jsonschema:"description=encoding of data if binary: hex or base64"`
	PrivateKeyPEM  string `json:"private_key_pem" jsonschema:"description=PEM-encoded ECDSA private key"`
	Hash           string `json:"hash,omitempty" jsonschema:"description=hash algorithm: sha256 (default), sha384, sha512, keccak256"`
}

func handleECDSASign(_ context.Context, _ *mcp.CallToolRequest, args ecdsaSignArgs) (*mcp.CallToolResult, any, error) {
	dataBytes, err := decodeData(args.Data, args.DataEncoding)
	if err != nil {
		return errResult(fmt.Sprintf("invalid data: %v", err))
	}

	privKey, err := parseECPrivateKeyPEM(args.PrivateKeyPEM)
	if err != nil {
		return errResult(fmt.Sprintf("invalid private key: %v", err))
	}

	hashAlg := args.Hash
	if hashAlg == "" {
		hashAlg = "sha256"
	}
	digest, err := hashData(dataBytes, hashAlg)
	if err != nil {
		return errResult(err.Error())
	}

	r, s, err := ecdsa.Sign(rand.Reader, privKey, digest)
	if err != nil {
		return errResult(fmt.Sprintf("signing failed: %v", err))
	}

	sigDER, err := asn1.Marshal(ecdsaSignature{R: r, S: s})
	if err != nil {
		return errResult(fmt.Sprintf("failed to encode signature: %v", err))
	}

	sigHex, err := encodeData(sigDER, "hex")
	if err != nil {
		return errResult(fmt.Sprintf("failed to encode signature: %v", err))
	}
	sigB64, err := encodeData(sigDER, "base64")
	if err != nil {
		return errResult(fmt.Sprintf("failed to encode signature: %v", err))
	}

	return textResult(map[string]any{
		"signature_hex":    sigHex,
		"signature_base64": sigB64,
		"curve":            privKey.Curve.Params().Name,
		"hash_used":        hashAlg,
	})
}

// helpers -------------------------------------------------------------------

func parseECPublicKeyPEM(pemStr string) (*ecdsa.PublicKey, error) {
	block, _ := pem.Decode([]byte(pemStr))
	if block == nil {
		return nil, fmt.Errorf("no PEM block found")
	}
	pub, err := x509.ParsePKIXPublicKey(block.Bytes)
	if err != nil {
		return nil, fmt.Errorf("failed to parse public key: %w", err)
	}
	ecKey, ok := pub.(*ecdsa.PublicKey)
	if !ok {
		return nil, fmt.Errorf("key is not an ECDSA public key (got %T)", pub)
	}
	return ecKey, nil
}

func parseECPrivateKeyPEM(pemStr string) (*ecdsa.PrivateKey, error) {
	block, _ := pem.Decode([]byte(pemStr))
	if block == nil {
		return nil, fmt.Errorf("no PEM block found")
	}
	// try PKCS8 first, then SEC1
	if key, err := x509.ParsePKCS8PrivateKey(block.Bytes); err == nil {
		if ecKey, ok := key.(*ecdsa.PrivateKey); ok {
			return ecKey, nil
		}
		return nil, fmt.Errorf("PKCS8 key is not ECDSA (got %T)", key)
	}
	ecKey, err := x509.ParseECPrivateKey(block.Bytes)
	if err != nil {
		return nil, fmt.Errorf("failed to parse EC private key (tried PKCS8 and SEC1): %w", err)
	}
	return ecKey, nil
}

func registerECDSA(s *mcp.Server) {
	mcp.AddTool(s, &mcp.Tool{
		Name:        "ecdsa_verify",
		Description: "Verify a DER-encoded ECDSA signature over arbitrary data. Supports P-256, P-384, P-521 and sha256/sha384/sha512/keccak256 hash algorithms.",
	}, handleECDSAVerify)

	mcp.AddTool(s, &mcp.Tool{
		Name:        "ecdsa_sign",
		Description: "Sign data with an ECDSA private key. Returns DER-encoded signature as hex and base64. For local development and test fixture generation only -- private key is visible to the MCP client.",
	}, handleECDSASign)
}

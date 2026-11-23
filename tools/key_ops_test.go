package tools

import (
	"context"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"testing"

	"github.com/modelcontextprotocol/go-sdk/mcp"
)

func pemECDSAPrivateKey(t *testing.T) string {
	t.Helper()
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("generate ecdsa key: %v", err)
	}
	der, err := x509.MarshalECPrivateKey(priv)
	if err != nil {
		t.Fatalf("marshal ecdsa key: %v", err)
	}
	return string(pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: der}))
}

func pemRSAPrivateKey(t *testing.T) string {
	t.Helper()
	priv, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatalf("generate rsa key: %v", err)
	}
	der := x509.MarshalPKCS1PrivateKey(priv)
	return string(pem.EncodeToMemory(&pem.Block{Type: "RSA PRIVATE KEY", Bytes: der}))
}

func pemEd25519PrivateKey(t *testing.T) string {
	t.Helper()
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("generate ed25519 key: %v", err)
	}
	der, err := x509.MarshalPKCS8PrivateKey(priv)
	if err != nil {
		t.Fatalf("marshal ed25519 key: %v", err)
	}
	return string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der}))
}

// mustRegisterEnvKey registers an env-type key in the temp registry and sets
// the env var to the provided PEM string.
func mustRegisterEnvKey(t *testing.T, name, envVar, pemStr string) {
	t.Helper()
	t.Setenv(envVar, pemStr)
	mustRegister(t, keyRegisterArgs{Name: name, Type: "env", Ref: envVar})
}

func TestKeySign_Valid(t *testing.T) {
	withTempRegistry(t)
	mustRegisterEnvKey(t, "my-key", "MY_ECDSA_KEY", pemECDSAPrivateKey(t))

	result, _, err := handleKeySign(context.Background(), nil, keySignArgs{
		KeyName:  "my-key",
		Data:     "aGVsbG8=", // base64 "hello"
		Encoding: "base64",
	})
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if result.IsError {
		t.Fatalf("unexpected error result: %s", result.Content[0].(*mcp.TextContent).Text)
	}
	var out map[string]any
	if err := json.Unmarshal([]byte(result.Content[0].(*mcp.TextContent).Text), &out); err != nil {
		t.Fatalf("unmarshal: %v", err)
	}
	if out["signature"] == nil || out["signature"] == "" {
		t.Error("expected non-empty signature in result")
	}
	if out["key_type"] != "env" {
		t.Errorf("expected key_type=env, got %v", out["key_type"])
	}
}

func TestKeySign_Verify_Roundtrip(t *testing.T) {
	withTempRegistry(t)
	mustRegisterEnvKey(t, "my-key", "MY_ED25519_KEY", pemEd25519PrivateKey(t))

	data := "aGVsbG8gd29ybGQ=" // base64 "hello world"

	signResult, _, err := handleKeySign(context.Background(), nil, keySignArgs{
		KeyName:  "my-key",
		Data:     data,
		Encoding: "base64",
	})
	if err != nil {
		t.Fatalf("sign unexpected error: %v", err)
	}
	if signResult.IsError {
		t.Fatalf("sign error result: %s", signResult.Content[0].(*mcp.TextContent).Text)
	}
	var signOut map[string]any
	if err := json.Unmarshal([]byte(signResult.Content[0].(*mcp.TextContent).Text), &signOut); err != nil {
		t.Fatalf("unmarshal sign result: %v", err)
	}
	sig := signOut["signature"].(string)

	verifyResult, _, err := handleKeyVerify(context.Background(), nil, keyVerifyArgs{
		KeyName:   "my-key",
		Data:      data,
		Signature: sig,
		Encoding:  "base64",
	})
	if err != nil {
		t.Fatalf("verify unexpected error: %v", err)
	}
	if verifyResult.IsError {
		t.Fatalf("verify error result: %s", verifyResult.Content[0].(*mcp.TextContent).Text)
	}
	var verifyOut map[string]any
	if err := json.Unmarshal([]byte(verifyResult.Content[0].(*mcp.TextContent).Text), &verifyOut); err != nil {
		t.Fatalf("unmarshal verify result: %v", err)
	}
	if verifyOut["verified"] != true {
		t.Errorf("expected verified=true, got %v", verifyOut["verified"])
	}
}

func TestKeyEncrypt_Decrypt_Roundtrip(t *testing.T) {
	withTempRegistry(t)
	mustRegisterEnvKey(t, "my-rsa-key", "MY_RSA_KEY", pemRSAPrivateKey(t))

	encResult, _, err := handleKeyEncrypt(context.Background(), nil, keyEncryptArgs{
		KeyName:  "my-rsa-key",
		Data:     "secret message",
		Encoding: "base64",
	})
	if err != nil {
		t.Fatalf("encrypt unexpected error: %v", err)
	}
	if encResult.IsError {
		t.Fatalf("encrypt error result: %s", encResult.Content[0].(*mcp.TextContent).Text)
	}
	var encOut map[string]any
	if err := json.Unmarshal([]byte(encResult.Content[0].(*mcp.TextContent).Text), &encOut); err != nil {
		t.Fatalf("unmarshal encrypt result: %v", err)
	}
	ciphertext := encOut["ciphertext"].(string)

	decResult, _, err := handleKeyDecrypt(context.Background(), nil, keyDecryptArgs{
		KeyName:    "my-rsa-key",
		Ciphertext: ciphertext,
		Encoding:   "base64",
	})
	if err != nil {
		t.Fatalf("decrypt unexpected error: %v", err)
	}
	if decResult.IsError {
		t.Fatalf("decrypt error result: %s", decResult.Content[0].(*mcp.TextContent).Text)
	}
	var decOut map[string]any
	if err := json.Unmarshal([]byte(decResult.Content[0].(*mcp.TextContent).Text), &decOut); err != nil {
		t.Fatalf("unmarshal decrypt result: %v", err)
	}
	if decOut["plaintext"] != "secret message" {
		t.Errorf("expected plaintext='secret message', got %v", decOut["plaintext"])
	}
}

func TestKeySign_KeyNotFound(t *testing.T) {
	withTempRegistry(t)

	result, _, err := handleKeySign(context.Background(), nil, keySignArgs{
		KeyName: "nonexistent",
		Data:    "data",
	})
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if !result.IsError {
		t.Error("expected error result for missing key")
	}
}

func TestKeyEncrypt_UnsupportedBySSHAgent(t *testing.T) {
	withTempRegistry(t)
	mustRegister(t, keyRegisterArgs{Name: "agent-key", Type: "ssh-agent", Ref: "my-key"})

	result, _, err := handleKeyEncrypt(context.Background(), nil, keyEncryptArgs{
		KeyName: "agent-key",
		Data:    "data",
	})
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if !result.IsError {
		t.Error("expected error result for unsupported operation")
	}
}

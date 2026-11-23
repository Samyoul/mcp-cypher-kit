package tools

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"testing"

	"github.com/modelcontextprotocol/go-sdk/mcp"
)

// Static P-256 key pair and pre-computed sha256 signature of "hello world",
// generated once for deterministic e2e testing.
var ecdsaStaticPrivKeyPEM = "-----BEGIN PRIVATE KEY-----\nMIGHAgEAMBMGByqGSM49AgEGCCqGSM49AwEHBG0wawIBAQQgNpzexboifh3X9HZR\na8oBsuWi3ROP3sGFgB8gbPHUE3+hRANCAARzmIqFRsmLWS4S82RfmC2jKfuGcPTL\nnKcpXB3fFmu7Po8Hqnm1J4OCu25xW1VZdFYpJpiCQBVuDG6KKlFD4+Nc\n-----END PRIVATE KEY-----\n"
var ecdsaStaticPubKeyPEM = "-----BEGIN PUBLIC KEY-----\nMFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAEc5iKhUbJi1kuEvNkX5gtoyn7hnD0\ny5ynKVwd3xZruz6PB6p5tSeDgrtucVtVWXRWKSaYgkAVbgxuiipRQ+PjXA==\n-----END PUBLIC KEY-----\n"
var ecdsaStaticSigHex = "3045022100af0e3b891afdb8fb684e0d61fcd5e8fad079d402306790c5d1f191a367233b80022013e3b19c8108c288a0723098a64857a51c58c4256be086a72c9502b6db1e4aa7"

var rawJSONECDSASign = json.RawMessage(`{
	"data": "hello world",
	"private_key_pem": "-----BEGIN PRIVATE KEY-----\nMIGHAgEAMBMGByqGSM49AgEGCCqGSM49AwEHBG0wawIBAQQgNpzexboifh3X9HZR\na8oBsuWi3ROP3sGFgB8gbPHUE3+hRANCAARzmIqFRsmLWS4S82RfmC2jKfuGcPTL\nnKcpXB3fFmu7Po8Hqnm1J4OCu25xW1VZdFYpJpiCQBVuDG6KKlFD4+Nc\n-----END PRIVATE KEY-----\n"
}`)

var rawJSONECDSAVerify = json.RawMessage(`{
	"data": "hello world",
	"signature": "3045022100af0e3b891afdb8fb684e0d61fcd5e8fad079d402306790c5d1f191a367233b80022013e3b19c8108c288a0723098a64857a51c58c4256be086a72c9502b6db1e4aa7",
	"public_key_pem": "-----BEGIN PUBLIC KEY-----\nMFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAEc5iKhUbJi1kuEvNkX5gtoyn7hnD0\ny5ynKVwd3xZruz6PB6p5tSeDgrtucVtVWXRWKSaYgkAVbgxuiipRQ+PjXA==\n-----END PUBLIC KEY-----\n"
}`)

// makeECKeyPair generates a fresh P-256 key pair in PKCS8/PKIX PEM format.
func makeECKeyPair(t *testing.T) (privKeyPEM, pubKeyPEM string) {
	t.Helper()
	privKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("ecdsa.GenerateKey: %v", err)
	}
	privDER, err := x509.MarshalPKCS8PrivateKey(privKey)
	if err != nil {
		t.Fatalf("MarshalPKCS8PrivateKey: %v", err)
	}
	pubDER, err := x509.MarshalPKIXPublicKey(&privKey.PublicKey)
	if err != nil {
		t.Fatalf("MarshalPKIXPublicKey: %v", err)
	}
	return string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: privDER})),
		string(pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: pubDER}))
}

// --- parseECPublicKeyPEM ---

func TestParseECPublicKeyPEM_Valid(t *testing.T) {
	_, pubKeyPEM := makeECKeyPair(t)
	key, err := parseECPublicKeyPEM(pubKeyPEM)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if key == nil {
		t.Fatal("expected non-nil key")
	}
}

func TestParseECPublicKeyPEM_NoPEMBlock(t *testing.T) {
	_, err := parseECPublicKeyPEM("not pem")
	if err == nil {
		t.Fatal("expected error for missing PEM block")
	}
}

func TestParseECPublicKeyPEM_RSAKey(t *testing.T) {
	rsaKey, _ := rsa.GenerateKey(rand.Reader, 2048)
	rsaDER, _ := x509.MarshalPKIXPublicKey(&rsaKey.PublicKey)
	rsaPEM := string(pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: rsaDER}))
	_, err := parseECPublicKeyPEM(rsaPEM)
	if err == nil {
		t.Fatal("expected error for non-ECDSA public key")
	}
}

func TestParseECPublicKeyPEM_InvalidDER(t *testing.T) {
	badPEM := string(pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: []byte("not der")}))
	_, err := parseECPublicKeyPEM(badPEM)
	if err == nil {
		t.Fatal("expected error for invalid DER")
	}
}

// --- parseECPrivateKeyPEM ---

func TestParseECPrivateKeyPEM_PKCS8(t *testing.T) {
	privKeyPEM, _ := makeECKeyPair(t)
	key, err := parseECPrivateKeyPEM(privKeyPEM)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if key == nil {
		t.Fatal("expected non-nil key")
	}
}

func TestParseECPrivateKeyPEM_SEC1(t *testing.T) {
	privKey, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	sec1DER, _ := x509.MarshalECPrivateKey(privKey)
	sec1PEM := string(pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: sec1DER}))
	key, err := parseECPrivateKeyPEM(sec1PEM)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if key == nil {
		t.Fatal("expected non-nil key")
	}
}

func TestParseECPrivateKeyPEM_NoPEMBlock(t *testing.T) {
	_, err := parseECPrivateKeyPEM("not pem")
	if err == nil {
		t.Fatal("expected error for missing PEM block")
	}
}

func TestParseECPrivateKeyPEM_RSA_PKCS8(t *testing.T) {
	rsaKey, _ := rsa.GenerateKey(rand.Reader, 2048)
	rsaDER, _ := x509.MarshalPKCS8PrivateKey(rsaKey)
	rsaPEM := string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: rsaDER}))
	_, err := parseECPrivateKeyPEM(rsaPEM)
	if err == nil {
		t.Fatal("expected error for PKCS8 RSA key")
	}
}

func TestParseECPrivateKeyPEM_InvalidDER(t *testing.T) {
	badPEM := string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: []byte("not der")}))
	_, err := parseECPrivateKeyPEM(badPEM)
	if err == nil {
		t.Fatal("expected error for invalid DER")
	}
}

// --- handleECDSASign ---

func TestECDSASign_Valid(t *testing.T) {
	privKeyPEM, _ := makeECKeyPair(t)
	result, _, err := handleECDSASign(context.Background(), nil, ecdsaSignArgs{
		Data:          "hello",
		PrivateKeyPEM: privKeyPEM,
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
	for _, k := range []string{"signature_hex", "signature_base64", "curve", "hash_used"} {
		if _, ok := out[k]; !ok {
			t.Errorf("missing key %q in sign result", k)
		}
	}
	if out["hash_used"] != "sha256" {
		t.Errorf("expected default hash sha256, got %v", out["hash_used"])
	}
	if out["curve"] != "P-256" {
		t.Errorf("expected curve P-256, got %v", out["curve"])
	}
}

func TestECDSASign_InvalidPrivKeyPEM(t *testing.T) {
	result, _, err := handleECDSASign(context.Background(), nil, ecdsaSignArgs{
		Data:          "hello",
		PrivateKeyPEM: "not pem",
	})
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if !result.IsError {
		t.Error("expected error result for invalid private key PEM")
	}
}

func TestECDSASign_InvalidDataEncoding(t *testing.T) {
	privKeyPEM, _ := makeECKeyPair(t)
	result, _, err := handleECDSASign(context.Background(), nil, ecdsaSignArgs{
		Data:          "zzzz",
		DataEncoding:  "hex",
		PrivateKeyPEM: privKeyPEM,
	})
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if !result.IsError {
		t.Error("expected error result for invalid hex data")
	}
}

func TestECDSASign_UnknownHash(t *testing.T) {
	privKeyPEM, _ := makeECKeyPair(t)
	result, _, err := handleECDSASign(context.Background(), nil, ecdsaSignArgs{
		Data:          "hello",
		PrivateKeyPEM: privKeyPEM,
		Hash:          "md5",
	})
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if !result.IsError {
		t.Error("expected error result for unknown hash algorithm")
	}
}

func TestECDSASign_AllHashAlgorithms(t *testing.T) {
	privKeyPEM, _ := makeECKeyPair(t)
	for _, alg := range []string{"sha256", "sha384", "sha512", "keccak256"} {
		result, _, err := handleECDSASign(context.Background(), nil, ecdsaSignArgs{
			Data:          "test",
			PrivateKeyPEM: privKeyPEM,
			Hash:          alg,
		})
		if err != nil {
			t.Errorf("%s: unexpected error: %v", alg, err)
			continue
		}
		if result.IsError {
			t.Errorf("%s: unexpected error result", alg)
			continue
		}
		var out map[string]any
		if err := json.Unmarshal([]byte(result.Content[0].(*mcp.TextContent).Text), &out); err != nil {
			t.Fatalf("unmarshal: %v", err)
		}
		if out["hash_used"] != alg {
			t.Errorf("%s: expected hash_used=%s, got %v", alg, alg, out["hash_used"])
		}
	}
}

func TestECDSASign_HexData(t *testing.T) {
	privKeyPEM, _ := makeECKeyPair(t)
	result, _, err := handleECDSASign(context.Background(), nil, ecdsaSignArgs{
		Data:          "deadbeef",
		DataEncoding:  "hex",
		PrivateKeyPEM: privKeyPEM,
	})
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if result.IsError {
		t.Fatalf("unexpected error result: %s", result.Content[0].(*mcp.TextContent).Text)
	}
}

// --- handleECDSAVerify ---

func TestECDSAVerify_Valid(t *testing.T) {
	privKeyPEM, pubKeyPEM := makeECKeyPair(t)
	// sign
	signResult, _, _ := handleECDSASign(context.Background(), nil, ecdsaSignArgs{
		Data:          "test data",
		PrivateKeyPEM: privKeyPEM,
	})
	var signOut map[string]any
	if err := json.Unmarshal([]byte(signResult.Content[0].(*mcp.TextContent).Text), &signOut); err != nil {
		t.Fatalf("unmarshal: %v", err)
	}
	sigHex := signOut["signature_hex"].(string)
	// verify
	result, _, err := handleECDSAVerify(context.Background(), nil, ecdsaVerifyArgs{
		Data:         "test data",
		Signature:    sigHex,
		PublicKeyPEM: pubKeyPEM,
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
	if out["valid"] != true {
		t.Errorf("expected valid=true, got %v", out["valid"])
	}
}

func TestECDSAVerify_StaticVector(t *testing.T) {
	result, _, err := handleECDSAVerify(context.Background(), nil, ecdsaVerifyArgs{
		Data:         "hello world",
		Signature:    ecdsaStaticSigHex,
		PublicKeyPEM: ecdsaStaticPubKeyPEM,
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
	if out["valid"] != true {
		t.Errorf("expected valid=true for static vector, got %v", out["valid"])
	}
}

func TestECDSAVerify_CorruptedSignature(t *testing.T) {
	sigBytes, _ := hex.DecodeString(ecdsaStaticSigHex)
	sigBytes[20] ^= 0xff // flip a byte in the middle of the R value (avoids first-byte DER validity check)
	result, _, err := handleECDSAVerify(context.Background(), nil, ecdsaVerifyArgs{
		Data:         "hello world",
		Signature:    hex.EncodeToString(sigBytes),
		PublicKeyPEM: ecdsaStaticPubKeyPEM,
	})
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	var out map[string]any
	if err := json.Unmarshal([]byte(result.Content[0].(*mcp.TextContent).Text), &out); err != nil {
		t.Fatalf("unmarshal: %v", err)
	}
	if out["valid"] != false {
		t.Errorf("expected valid=false for corrupted signature, got %v", out["valid"])
	}
}

func TestECDSAVerify_WrongKey(t *testing.T) {
	_, pubKeyPEM2 := makeECKeyPair(t) // different key pair
	result, _, err := handleECDSAVerify(context.Background(), nil, ecdsaVerifyArgs{
		Data:         "hello world",
		Signature:    ecdsaStaticSigHex,
		PublicKeyPEM: pubKeyPEM2,
	})
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	var out map[string]any
	if err := json.Unmarshal([]byte(result.Content[0].(*mcp.TextContent).Text), &out); err != nil {
		t.Fatalf("unmarshal: %v", err)
	}
	if out["valid"] != false {
		t.Errorf("expected valid=false for wrong key, got %v", out["valid"])
	}
}

func TestECDSAVerify_InvalidDataEncoding(t *testing.T) {
	result, _, err := handleECDSAVerify(context.Background(), nil, ecdsaVerifyArgs{
		Data:         "zzzz",
		DataEncoding: "hex",
		Signature:    ecdsaStaticSigHex,
		PublicKeyPEM: ecdsaStaticPubKeyPEM,
	})
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if !result.IsError {
		t.Error("expected error result for invalid hex data")
	}
}

func TestECDSAVerify_InvalidSignatureEncoding(t *testing.T) {
	result, _, err := handleECDSAVerify(context.Background(), nil, ecdsaVerifyArgs{
		Data:              "hello world",
		Signature:         "not!valid!base64!!!",
		SignatureEncoding: "base64",
		PublicKeyPEM:      ecdsaStaticPubKeyPEM,
	})
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if !result.IsError {
		t.Error("expected error result for invalid base64 signature")
	}
}

func TestECDSAVerify_InvalidPublicKeyPEM(t *testing.T) {
	result, _, err := handleECDSAVerify(context.Background(), nil, ecdsaVerifyArgs{
		Data:         "hello world",
		Signature:    ecdsaStaticSigHex,
		PublicKeyPEM: "not pem",
	})
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if !result.IsError {
		t.Error("expected error result for invalid public key PEM")
	}
}

func TestECDSAVerify_UnknownHash(t *testing.T) {
	result, _, err := handleECDSAVerify(context.Background(), nil, ecdsaVerifyArgs{
		Data:         "hello world",
		Signature:    ecdsaStaticSigHex,
		PublicKeyPEM: ecdsaStaticPubKeyPEM,
		Hash:         "md5",
	})
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if !result.IsError {
		t.Error("expected error result for unknown hash algorithm")
	}
}

func TestECDSAVerify_InvalidDERSignature(t *testing.T) {
	notDERHex := hex.EncodeToString([]byte("not valid DER"))
	result, _, err := handleECDSAVerify(context.Background(), nil, ecdsaVerifyArgs{
		Data:         "hello world",
		Signature:    notDERHex,
		PublicKeyPEM: ecdsaStaticPubKeyPEM,
	})
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if !result.IsError {
		t.Error("expected error result for non-DER signature bytes")
	}
}

func TestECDSAVerify_Base64Signature(t *testing.T) {
	privKeyPEM, pubKeyPEM := makeECKeyPair(t)
	// sign to get DER signature
	signResult, _, _ := handleECDSASign(context.Background(), nil, ecdsaSignArgs{
		Data:          "base64 test",
		PrivateKeyPEM: privKeyPEM,
	})
	var signOut map[string]any
	if err := json.Unmarshal([]byte(signResult.Content[0].(*mcp.TextContent).Text), &signOut); err != nil {
		t.Fatalf("unmarshal: %v", err)
	}
	sigB64 := signOut["signature_base64"].(string)
	// verify using base64 encoding
	result, _, err := handleECDSAVerify(context.Background(), nil, ecdsaVerifyArgs{
		Data:              "base64 test",
		Signature:         sigB64,
		SignatureEncoding: "base64",
		PublicKeyPEM:      pubKeyPEM,
	})
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	var out map[string]any
	if err := json.Unmarshal([]byte(result.Content[0].(*mcp.TextContent).Text), &out); err != nil {
		t.Fatalf("unmarshal: %v", err)
	}
	if out["valid"] != true {
		t.Errorf("expected valid=true for base64 signature, got %v", out["valid"])
	}
}

func TestECDSASign_Base64Data(t *testing.T) {
	privKeyPEM, pubKeyPEM := makeECKeyPair(t)
	b64 := base64.StdEncoding.EncodeToString([]byte("hello base64"))

	signResult, _, _ := handleECDSASign(context.Background(), nil, ecdsaSignArgs{
		Data:          b64,
		DataEncoding:  "base64",
		PrivateKeyPEM: privKeyPEM,
	})
	if signResult.IsError {
		t.Fatalf("unexpected error: %s", signResult.Content[0].(*mcp.TextContent).Text)
	}
	var signOut map[string]any
	if err := json.Unmarshal([]byte(signResult.Content[0].(*mcp.TextContent).Text), &signOut); err != nil {
		t.Fatalf("unmarshal: %v", err)
	}
	sigHex := signOut["signature_hex"].(string)

	verifyResult, _, err := handleECDSAVerify(context.Background(), nil, ecdsaVerifyArgs{
		Data:         b64,
		DataEncoding: "base64",
		Signature:    sigHex,
		PublicKeyPEM: pubKeyPEM,
	})
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	var out map[string]any
	if err := json.Unmarshal([]byte(verifyResult.Content[0].(*mcp.TextContent).Text), &out); err != nil {
		t.Fatalf("unmarshal: %v", err)
	}
	if out["valid"] != true {
		t.Errorf("expected valid=true for base64 data roundtrip, got %v", out["valid"])
	}
}

func TestECDSAVerify_AlternativeHashes(t *testing.T) {
	privKeyPEM, pubKeyPEM := makeECKeyPair(t)
	for _, alg := range []string{"sha384", "sha512", "keccak256"} {
		t.Run(alg, func(t *testing.T) {
			signResult, _, _ := handleECDSASign(context.Background(), nil, ecdsaSignArgs{
				Data:          "hash test",
				PrivateKeyPEM: privKeyPEM,
				Hash:          alg,
			})
			var signOut map[string]any
			if err := json.Unmarshal([]byte(signResult.Content[0].(*mcp.TextContent).Text), &signOut); err != nil {
				t.Fatalf("unmarshal: %v", err)
			}
			sigHex := signOut["signature_hex"].(string)

			result, _, err := handleECDSAVerify(context.Background(), nil, ecdsaVerifyArgs{
				Data:         "hash test",
				Signature:    sigHex,
				PublicKeyPEM: pubKeyPEM,
				Hash:         alg,
			})
			if err != nil {
				t.Fatalf("unexpected error: %v", err)
			}
			var out map[string]any
			if err := json.Unmarshal([]byte(result.Content[0].(*mcp.TextContent).Text), &out); err != nil {
				t.Fatalf("unmarshal: %v", err)
			}
			if out["valid"] != true {
				t.Errorf("expected valid=true for %s, got %v", alg, out["valid"])
			}
			if out["hash_used"] != alg {
				t.Errorf("expected hash_used=%s, got %v", alg, out["hash_used"])
			}
		})
	}
}

// --- end-to-end JSON tests ---

func TestECDSA_E2E_RawJSON_Sign(t *testing.T) {
	cs := newTestServer(t)

	res, err := cs.CallTool(context.Background(), &mcp.CallToolParams{
		Name:      "ecdsa_sign",
		Arguments: rawJSONECDSASign,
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
	if _, ok := out["signature_hex"]; !ok {
		t.Error("expected 'signature_hex' in sign output")
	}
	if out["curve"] != "P-256" {
		t.Errorf("expected curve P-256, got %v", out["curve"])
	}
}

func TestECDSA_E2E_RawJSON_Verify(t *testing.T) {
	cs := newTestServer(t)

	res, err := cs.CallTool(context.Background(), &mcp.CallToolParams{
		Name:      "ecdsa_verify",
		Arguments: rawJSONECDSAVerify,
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
		t.Errorf("expected valid=true for static vector, got %v (hash_used=%v)", out["valid"], out["hash_used"])
	}
}

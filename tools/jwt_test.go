package tools

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"strings"
	"testing"
	"time"

	"github.com/lestrrat-go/jwx/v3/jwa"
	"github.com/lestrrat-go/jwx/v3/jwk"
	"github.com/lestrrat-go/jwx/v3/jwt"
	"github.com/modelcontextprotocol/go-sdk/mcp"
)

// rawJSONJWTDecode is a minimal alg=none JWT as a raw JSON tool call argument.
// header: {"alg":"none","typ":"JWT"}  payload: {"sub":"test"}
var rawJSONJWTDecode = json.RawMessage(`{
	"token": "eyJhbGciOiJub25lIiwidHlwIjoiSldUIn0.eyJzdWIiOiJ0ZXN0In0."
}`)

// makeUnsignedJWT builds a decode-only JWT from arbitrary header/payload maps.
// The signature part is a fixed placeholder; the token is not cryptographically valid.
func makeUnsignedJWT(header, payload map[string]any) string {
	h, _ := json.Marshal(header)
	p, _ := json.Marshal(payload)
	return base64.RawURLEncoding.EncodeToString(h) + "." +
		base64.RawURLEncoding.EncodeToString(p) + ".fakesig"
}

// makeSignedJWT generates an ES256-signed JWT valid for one hour and returns
// the token string and the PEM-encoded public key for verification.
func makeSignedJWT(t *testing.T) (string, string) {
	t.Helper()
	privKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("ecdsa.GenerateKey: %v", err)
	}
	pubDER, err := x509.MarshalPKIXPublicKey(&privKey.PublicKey)
	if err != nil {
		t.Fatalf("MarshalPKIXPublicKey: %v", err)
	}
	pubKeyPEM := string(pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: pubDER}))
	jwkKey, err := jwk.Import(privKey)
	if err != nil {
		t.Fatalf("jwk.Import: %v", err)
	}
	tok, err := jwt.NewBuilder().
		Subject("test-subject").
		IssuedAt(time.Now()).
		Expiration(time.Now().Add(time.Hour)).
		Issuer("test-issuer").
		Build()
	if err != nil {
		t.Fatalf("jwt.Build: %v", err)
	}
	signed, err := jwt.Sign(tok, jwt.WithKey(jwa.ES256(), jwkKey))
	if err != nil {
		t.Fatalf("jwt.Sign: %v", err)
	}
	return string(signed), pubKeyPEM
}

// makeExpiredSignedJWT generates an ES256-signed JWT whose exp is one hour in the past.
func makeExpiredSignedJWT(t *testing.T) (string, string) {
	t.Helper()
	privKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("ecdsa.GenerateKey: %v", err)
	}
	pubDER, err := x509.MarshalPKIXPublicKey(&privKey.PublicKey)
	if err != nil {
		t.Fatalf("MarshalPKIXPublicKey: %v", err)
	}
	pubKeyPEM := string(pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: pubDER}))
	jwkKey, err := jwk.Import(privKey)
	if err != nil {
		t.Fatalf("jwk.Import: %v", err)
	}
	tok, err := jwt.NewBuilder().
		Subject("test-subject").
		IssuedAt(time.Now().Add(-2 * time.Hour)).
		Expiration(time.Now().Add(-time.Hour)).
		Build()
	if err != nil {
		t.Fatalf("jwt.Build: %v", err)
	}
	signed, err := jwt.Sign(tok, jwt.WithKey(jwa.ES256(), jwkKey))
	if err != nil {
		t.Fatalf("jwt.Sign: %v", err)
	}
	return string(signed), pubKeyPEM
}

// --- handleJWTDecode ---

func TestJWTDecode_Valid(t *testing.T) {
	token := makeUnsignedJWT(
		map[string]any{"alg": "HS256", "typ": "JWT"},
		map[string]any{"sub": "user"},
	)
	result, _, err := handleJWTDecode(context.Background(), nil, jwtDecodeArgs{Token: token})
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if result.IsError {
		t.Fatal("expected no error result")
	}
	var out map[string]any
	if err := json.Unmarshal([]byte(result.Content[0].(*mcp.TextContent).Text), &out); err != nil {
		t.Fatalf("unmarshal: %v", err)
	}
	for _, k := range []string{"header", "payload", "raw", "signature"} {
		if _, ok := out[k]; !ok {
			t.Errorf("missing key %q in result", k)
		}
	}
}

func TestJWTDecode_NotThreeParts(t *testing.T) {
	result, _, err := handleJWTDecode(context.Background(), nil, jwtDecodeArgs{Token: "only.two"})
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if !result.IsError {
		t.Error("expected error result for token with wrong number of parts")
	}
}

func TestJWTDecode_InvalidHeaderBase64(t *testing.T) {
	result, _, err := handleJWTDecode(context.Background(), nil, jwtDecodeArgs{Token: "!!!.payload.sig"})
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if !result.IsError {
		t.Error("expected error result for invalid header base64")
	}
}

func TestJWTDecode_InvalidPayloadBase64(t *testing.T) {
	h, _ := json.Marshal(map[string]any{"alg": "HS256"})
	header := base64.RawURLEncoding.EncodeToString(h)
	result, _, err := handleJWTDecode(context.Background(), nil, jwtDecodeArgs{Token: header + ".!!!.sig"})
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if !result.IsError {
		t.Error("expected error result for invalid payload base64")
	}
}

func TestJWTDecode_InvalidHeaderJSON(t *testing.T) {
	badHeader := base64.RawURLEncoding.EncodeToString([]byte("not json"))
	p, _ := json.Marshal(map[string]any{"sub": "user"})
	payload := base64.RawURLEncoding.EncodeToString(p)
	result, _, err := handleJWTDecode(context.Background(), nil, jwtDecodeArgs{Token: badHeader + "." + payload + ".sig"})
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if !result.IsError {
		t.Error("expected error result for invalid header JSON")
	}
}

func TestJWTDecode_InvalidPayloadJSON(t *testing.T) {
	h, _ := json.Marshal(map[string]any{"alg": "HS256"})
	header := base64.RawURLEncoding.EncodeToString(h)
	badPayload := base64.RawURLEncoding.EncodeToString([]byte("not json"))
	result, _, err := handleJWTDecode(context.Background(), nil, jwtDecodeArgs{Token: header + "." + badPayload + ".sig"})
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if !result.IsError {
		t.Error("expected error result for invalid payload JSON")
	}
}

func TestJWTDecode_IATHuman(t *testing.T) {
	token := makeUnsignedJWT(
		map[string]any{"alg": "HS256"},
		map[string]any{"iat": int64(1700000000)},
	)
	result, _, _ := handleJWTDecode(context.Background(), nil, jwtDecodeArgs{Token: token})
	var out map[string]any
	if err := json.Unmarshal([]byte(result.Content[0].(*mcp.TextContent).Text), &out); err != nil {
		t.Fatalf("unmarshal: %v", err)
	}
	payload := out["payload"].(map[string]any)
	if _, ok := payload["iat_human"]; !ok {
		t.Error("expected iat_human in payload")
	}
}

func TestJWTDecode_NBFHuman(t *testing.T) {
	token := makeUnsignedJWT(
		map[string]any{"alg": "HS256"},
		map[string]any{"nbf": int64(1700000000)},
	)
	result, _, _ := handleJWTDecode(context.Background(), nil, jwtDecodeArgs{Token: token})
	var out map[string]any
	if err := json.Unmarshal([]byte(result.Content[0].(*mcp.TextContent).Text), &out); err != nil {
		t.Fatalf("unmarshal: %v", err)
	}
	payload := out["payload"].(map[string]any)
	if _, ok := payload["nbf_human"]; !ok {
		t.Error("expected nbf_human in payload")
	}
}

func TestJWTDecode_ExpNotExpired(t *testing.T) {
	future := time.Now().Add(time.Hour).Unix()
	token := makeUnsignedJWT(
		map[string]any{"alg": "HS256"},
		map[string]any{"exp": future},
	)
	result, _, _ := handleJWTDecode(context.Background(), nil, jwtDecodeArgs{Token: token})
	var out map[string]any
	if err := json.Unmarshal([]byte(result.Content[0].(*mcp.TextContent).Text), &out); err != nil {
		t.Fatalf("unmarshal: %v", err)
	}
	payload := out["payload"].(map[string]any)
	if payload["expired"] != false {
		t.Errorf("expected expired=false, got %v", payload["expired"])
	}
	if _, ok := payload["exp_human"]; !ok {
		t.Error("expected exp_human in payload")
	}
}

func TestJWTDecode_ExpExpired(t *testing.T) {
	past := time.Now().Add(-time.Hour).Unix()
	token := makeUnsignedJWT(
		map[string]any{"alg": "HS256"},
		map[string]any{"exp": past},
	)
	result, _, _ := handleJWTDecode(context.Background(), nil, jwtDecodeArgs{Token: token})
	var out map[string]any
	if err := json.Unmarshal([]byte(result.Content[0].(*mcp.TextContent).Text), &out); err != nil {
		t.Fatalf("unmarshal: %v", err)
	}
	payload := out["payload"].(map[string]any)
	if payload["expired"] != true {
		t.Errorf("expected expired=true, got %v", payload["expired"])
	}
	if payload["expires_in"] != "expired" {
		t.Errorf("expected expires_in='expired', got %v", payload["expires_in"])
	}
}

func TestJWTDecode_AlgNoneWarning(t *testing.T) {
	token := makeUnsignedJWT(
		map[string]any{"alg": "none", "typ": "JWT"},
		map[string]any{"sub": "user"},
	)
	result, _, _ := handleJWTDecode(context.Background(), nil, jwtDecodeArgs{Token: token})
	var out map[string]any
	if err := json.Unmarshal([]byte(result.Content[0].(*mcp.TextContent).Text), &out); err != nil {
		t.Fatalf("unmarshal: %v", err)
	}
	if _, ok := out["warning"]; !ok {
		t.Error("expected warning for alg=none token")
	}
}

// --- algFromHeader ---

func TestAlgFromHeader_ValidES256(t *testing.T) {
	token := makeUnsignedJWT(map[string]any{"alg": "ES256"}, map[string]any{})
	alg, err := algFromHeader(token)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if alg.String() != "ES256" {
		t.Errorf("expected ES256, got %v", alg)
	}
}

func TestAlgFromHeader_InvalidJWT(t *testing.T) {
	_, err := algFromHeader("notajwt")
	if err == nil {
		t.Fatal("expected error for invalid JWT")
	}
}

func TestAlgFromHeader_UnsupportedAlg(t *testing.T) {
	token := makeUnsignedJWT(map[string]any{"alg": "FOOBAR"}, map[string]any{})
	_, err := algFromHeader(token)
	if err == nil {
		t.Fatal("expected error for unsupported algorithm")
	}
}

// --- handleJWTVerify ---

func TestJWTVerify_NoKey(t *testing.T) {
	result, _, err := handleJWTVerify(context.Background(), nil, jwtVerifyArgs{Token: "a.b.c"})
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if !result.IsError {
		t.Error("expected error result when no key provided")
	}
}

func TestJWTVerify_BothKeys(t *testing.T) {
	result, _, err := handleJWTVerify(context.Background(), nil, jwtVerifyArgs{
		Token:        "a.b.c",
		JWKSUrl:      "https://example.com/jwks",
		PublicKeyPEM: "-----BEGIN PUBLIC KEY-----\n-----END PUBLIC KEY-----",
	})
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if !result.IsError {
		t.Error("expected error result when both keys provided")
	}
}

func TestJWTVerify_ValidToken(t *testing.T) {
	tokenStr, pubKeyPEM := makeSignedJWT(t)
	result, _, err := handleJWTVerify(context.Background(), nil, jwtVerifyArgs{
		Token:        tokenStr,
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

func TestJWTVerify_ExpiredToken(t *testing.T) {
	tokenStr, pubKeyPEM := makeExpiredSignedJWT(t)
	result, _, err := handleJWTVerify(context.Background(), nil, jwtVerifyArgs{
		Token:        tokenStr,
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
	if out["valid"] != false {
		t.Errorf("expected valid=false for expired token, got %v", out["valid"])
	}
}

func TestJWTVerify_WrongKey(t *testing.T) {
	tokenStr, _ := makeSignedJWT(t)
	_, wrongPEM := makeSignedJWT(t) // different key pair
	result, _, err := handleJWTVerify(context.Background(), nil, jwtVerifyArgs{
		Token:        tokenStr,
		PublicKeyPEM: wrongPEM,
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

func TestJWTVerify_InvalidPEM(t *testing.T) {
	tokenStr, _ := makeSignedJWT(t)
	result, _, err := handleJWTVerify(context.Background(), nil, jwtVerifyArgs{
		Token:        tokenStr,
		PublicKeyPEM: "not a pem",
	})
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if !result.IsError {
		t.Error("expected error result for invalid PEM")
	}
}

func TestJWTVerify_IssuerMatch(t *testing.T) {
	tokenStr, pubKeyPEM := makeSignedJWT(t)
	result, _, err := handleJWTVerify(context.Background(), nil, jwtVerifyArgs{
		Token:        tokenStr,
		PublicKeyPEM: pubKeyPEM,
		Issuer:       "test-issuer",
	})
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	var out map[string]any
	if err := json.Unmarshal([]byte(result.Content[0].(*mcp.TextContent).Text), &out); err != nil {
		t.Fatalf("unmarshal: %v", err)
	}
	if out["valid"] != true {
		t.Errorf("expected valid=true with matching issuer, got %v", out["valid"])
	}
}

func TestJWTVerify_IssuerMismatch(t *testing.T) {
	tokenStr, pubKeyPEM := makeSignedJWT(t)
	result, _, err := handleJWTVerify(context.Background(), nil, jwtVerifyArgs{
		Token:        tokenStr,
		PublicKeyPEM: pubKeyPEM,
		Issuer:       "wrong-issuer",
	})
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	var out map[string]any
	if err := json.Unmarshal([]byte(result.Content[0].(*mcp.TextContent).Text), &out); err != nil {
		t.Fatalf("unmarshal: %v", err)
	}
	if out["valid"] != false {
		t.Errorf("expected valid=false with mismatched issuer, got %v", out["valid"])
	}
}

func TestJWTVerify_InvalidJWKSUrl(t *testing.T) {
	tokenStr, _ := makeSignedJWT(t)
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	result, _, err := handleJWTVerify(ctx, nil, jwtVerifyArgs{
		Token:   tokenStr,
		JWKSUrl: "http://localhost:0/jwks",
	})
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if !result.IsError {
		t.Error("expected error result for unreachable JWKS URL")
	}
}

// --- end-to-end JSON test ---

func TestJWTDecode_E2E_RawJSON(t *testing.T) {
	cs := newTestServer(t)

	res, err := cs.CallTool(context.Background(), &mcp.CallToolParams{
		Name:      "jwt_decode",
		Arguments: rawJSONJWTDecode,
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
	if _, ok := out["header"]; !ok {
		t.Error("expected 'header' in output")
	}
	if _, ok := out["warning"]; !ok {
		t.Error("expected 'warning' in output for alg=none token")
	}
	payload := out["payload"].(map[string]any)
	if !strings.EqualFold(payload["sub"].(string), "test") {
		t.Errorf("expected sub=test, got %v", payload["sub"])
	}
}

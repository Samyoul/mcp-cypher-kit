package tools

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/lestrrat-go/jwx/v3/jwk"
	"github.com/modelcontextprotocol/go-sdk/mcp"
)

// serveJWKS starts a test HTTP server that returns body as the JWKS response.
func serveJWKS(t *testing.T, body string) *httptest.Server {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		fmt.Fprint(w, body)
	}))
	t.Cleanup(srv.Close)
	return srv
}

// makeECPublicJWK returns a JWK wrapping a fresh P-256 public key.
func makeECPublicJWK(t *testing.T) jwk.Key {
	t.Helper()
	privKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("ecdsa.GenerateKey: %v", err)
	}
	k, err := jwk.Import(privKey.Public())
	if err != nil {
		t.Fatalf("jwk.Import: %v", err)
	}
	return k
}

// makeRSAPublicJWK returns a JWK wrapping a fresh 2048-bit RSA public key.
func makeRSAPublicJWK(t *testing.T) jwk.Key {
	t.Helper()
	privKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatalf("rsa.GenerateKey: %v", err)
	}
	k, err := jwk.Import(privKey.Public())
	if err != nil {
		t.Fatalf("jwk.Import: %v", err)
	}
	return k
}

// makeJWKSJSON serialises a set of JWK keys to a JWKS JSON string.
func makeJWKSJSON(t *testing.T, keys ...jwk.Key) string {
	t.Helper()
	set := jwk.NewSet()
	for _, k := range keys {
		if err := set.AddKey(k); err != nil {
			t.Fatalf("set.AddKey: %v", err)
		}
	}
	b, err := json.Marshal(set)
	if err != nil {
		t.Fatalf("json.Marshal: %v", err)
	}
	return string(b)
}

// --- handleJWKSFetch ---

func TestJWKSFetch_SingleECKey(t *testing.T) {
	srv := serveJWKS(t, makeJWKSJSON(t, makeECPublicJWK(t)))

	result, _, err := handleJWKSFetch(context.Background(), nil, jwksFetchArgs{URL: srv.URL})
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
	if out["key_count"] != float64(1) {
		t.Errorf("expected key_count=1, got %v", out["key_count"])
	}
	keys := out["keys"].([]any)
	key := keys[0].(map[string]any)
	if key["kty"] != "EC" {
		t.Errorf("expected kty=EC, got %v", key["kty"])
	}
	if key["public_key_pem"] == "" {
		t.Error("expected non-empty public_key_pem for EC key")
	}
}

func TestJWKSFetch_SingleRSAKey(t *testing.T) {
	srv := serveJWKS(t, makeJWKSJSON(t, makeRSAPublicJWK(t)))

	result, _, err := handleJWKSFetch(context.Background(), nil, jwksFetchArgs{URL: srv.URL})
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
	if out["key_count"] != float64(1) {
		t.Errorf("expected key_count=1, got %v", out["key_count"])
	}
	keys := out["keys"].([]any)
	key := keys[0].(map[string]any)
	if key["kty"] != "RSA" {
		t.Errorf("expected kty=RSA, got %v", key["kty"])
	}
	if key["public_key_pem"] == "" {
		t.Error("expected non-empty public_key_pem for RSA key")
	}
}

func TestJWKSFetch_MultipleKeys(t *testing.T) {
	srv := serveJWKS(t, makeJWKSJSON(t, makeECPublicJWK(t), makeECPublicJWK(t)))

	result, _, err := handleJWKSFetch(context.Background(), nil, jwksFetchArgs{URL: srv.URL})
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
	if out["key_count"] != float64(2) {
		t.Errorf("expected key_count=2, got %v", out["key_count"])
	}
	if len(out["keys"].([]any)) != 2 {
		t.Errorf("expected 2 keys in array")
	}
}

func TestJWKSFetch_EmptyKeySet(t *testing.T) {
	srv := serveJWKS(t, `{"keys":[]}`)

	result, _, err := handleJWKSFetch(context.Background(), nil, jwksFetchArgs{URL: srv.URL})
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
	if out["key_count"] != float64(0) {
		t.Errorf("expected key_count=0, got %v", out["key_count"])
	}
}

func TestJWKSFetch_UnreachableURL(t *testing.T) {
	result, _, err := handleJWKSFetch(context.Background(), nil, jwksFetchArgs{URL: "http://localhost:0/jwks"})
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if !result.IsError {
		t.Error("expected error result for unreachable URL")
	}
}

func TestJWKSFetch_InvalidJWKSResponse(t *testing.T) {
	srv := serveJWKS(t, "not json at all")

	result, _, err := handleJWKSFetch(context.Background(), nil, jwksFetchArgs{URL: srv.URL})
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if !result.IsError {
		t.Error("expected error result for invalid JWKS JSON")
	}
}

func TestJWKSFetch_KeyWithMetadata(t *testing.T) {
	k := makeECPublicJWK(t)
	k.Set("kid", "test-key-id")
	k.Set("use", "sig")
	k.Set("alg", "ES256")
	srv := serveJWKS(t, makeJWKSJSON(t, k))

	result, _, err := handleJWKSFetch(context.Background(), nil, jwksFetchArgs{URL: srv.URL})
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
	keys := out["keys"].([]any)
	key := keys[0].(map[string]any)
	if key["kid"] != "test-key-id" {
		t.Errorf("expected kid=test-key-id, got %v", key["kid"])
	}
	if key["use"] != "sig" {
		t.Errorf("expected use=sig, got %v", key["use"])
	}
	if !strings.EqualFold(key["alg"].(string), "ES256") {
		t.Errorf("expected alg=ES256, got %v", key["alg"])
	}
}

// --- end-to-end JSON test ---

func TestJWKSFetch_E2E(t *testing.T) {
	srv := serveJWKS(t, makeJWKSJSON(t, makeECPublicJWK(t)))
	cs := newTestServer(t)

	res, err := cs.CallTool(context.Background(), &mcp.CallToolParams{
		Name:      "jwks_fetch",
		Arguments: map[string]any{"url": srv.URL},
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
	if out["key_count"] != float64(1) {
		t.Errorf("expected key_count=1, got %v", out["key_count"])
	}
	keys := out["keys"].([]any)
	key := keys[0].(map[string]any)
	if !strings.HasPrefix(key["public_key_pem"].(string), "-----BEGIN PUBLIC KEY-----") {
		t.Errorf("expected PEM-encoded public key, got: %v", key["public_key_pem"])
	}
}

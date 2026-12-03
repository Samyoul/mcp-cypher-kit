package web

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

// --- FetchKeys ---

func TestFetchKeys_SingleECKey(t *testing.T) {
	srv := serveJWKS(t, makeJWKSJSON(t, makeECPublicJWK(t)))

	keys, err := FetchKeys(context.Background(), srv.URL)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if len(keys) != 1 {
		t.Fatalf("expected 1 key, got %d", len(keys))
	}
	if keys[0].Kty != "EC" {
		t.Errorf("expected kty=EC, got %q", keys[0].Kty)
	}
	if keys[0].PublicKeyPEM == "" {
		t.Error("expected non-empty public_key_pem for EC key")
	}
}

func TestFetchKeys_SingleRSAKey(t *testing.T) {
	srv := serveJWKS(t, makeJWKSJSON(t, makeRSAPublicJWK(t)))

	keys, err := FetchKeys(context.Background(), srv.URL)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if len(keys) != 1 {
		t.Fatalf("expected 1 key, got %d", len(keys))
	}
	if keys[0].Kty != "RSA" {
		t.Errorf("expected kty=RSA, got %q", keys[0].Kty)
	}
	if keys[0].PublicKeyPEM == "" {
		t.Error("expected non-empty public_key_pem for RSA key")
	}
}

func TestFetchKeys_MultipleKeys(t *testing.T) {
	srv := serveJWKS(t, makeJWKSJSON(t, makeECPublicJWK(t), makeECPublicJWK(t)))

	keys, err := FetchKeys(context.Background(), srv.URL)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if len(keys) != 2 {
		t.Errorf("expected 2 keys, got %d", len(keys))
	}
}

func TestFetchKeys_EmptyKeySet(t *testing.T) {
	srv := serveJWKS(t, `{"keys":[]}`)

	keys, err := FetchKeys(context.Background(), srv.URL)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if len(keys) != 0 {
		t.Errorf("expected 0 keys, got %d", len(keys))
	}
}

func TestFetchKeys_UnreachableURL(t *testing.T) {
	_, err := FetchKeys(context.Background(), "http://localhost:0/jwks")
	if err == nil {
		t.Error("expected error for unreachable URL")
	}
}

func TestFetchKeys_InvalidJWKSResponse(t *testing.T) {
	srv := serveJWKS(t, "not json at all")

	_, err := FetchKeys(context.Background(), srv.URL)
	if err == nil {
		t.Error("expected error for invalid JWKS JSON")
	}
}

func TestFetchKeys_KeyWithMetadata(t *testing.T) {
	k := makeECPublicJWK(t)
	if err := k.Set("kid", "test-key-id"); err != nil {
		t.Fatalf("set kid: %v", err)
	}
	if err := k.Set("use", "sig"); err != nil {
		t.Fatalf("set use: %v", err)
	}
	if err := k.Set("alg", "ES256"); err != nil {
		t.Fatalf("set alg: %v", err)
	}
	srv := serveJWKS(t, makeJWKSJSON(t, k))

	keys, err := FetchKeys(context.Background(), srv.URL)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if len(keys) != 1 {
		t.Fatalf("expected 1 key, got %d", len(keys))
	}
	if keys[0].Kid != "test-key-id" {
		t.Errorf("expected kid=test-key-id, got %q", keys[0].Kid)
	}
	if keys[0].Use != "sig" {
		t.Errorf("expected use=sig, got %q", keys[0].Use)
	}
	if !strings.EqualFold(keys[0].Alg, "ES256") {
		t.Errorf("expected alg=ES256, got %q", keys[0].Alg)
	}
	if !strings.HasPrefix(keys[0].PublicKeyPEM, "-----BEGIN PUBLIC KEY-----") {
		t.Errorf("expected PEM-encoded public key, got: %q", keys[0].PublicKeyPEM)
	}
}

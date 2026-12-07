package web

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
)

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

// --- DecodeToken ---

func TestDecodeToken_Valid(t *testing.T) {
	token := makeUnsignedJWT(
		map[string]any{"alg": "HS256", "typ": "JWT"},
		map[string]any{"sub": "user"},
	)
	result, err := DecodeToken(token)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if result.Header == nil {
		t.Error("expected non-nil header")
	}
	if result.Payload == nil {
		t.Error("expected non-nil payload")
	}
	if result.Raw == nil {
		t.Error("expected non-nil raw")
	}
}

func TestDecodeToken_NotThreeParts(t *testing.T) {
	_, err := DecodeToken("only.two")
	if err == nil {
		t.Error("expected error for token with wrong number of parts")
	}
}

func TestDecodeToken_InvalidHeaderBase64(t *testing.T) {
	_, err := DecodeToken("!!!.payload.sig")
	if err == nil {
		t.Error("expected error for invalid header base64")
	}
}

func TestDecodeToken_InvalidPayloadBase64(t *testing.T) {
	h, _ := json.Marshal(map[string]any{"alg": "HS256"})
	header := base64.RawURLEncoding.EncodeToString(h)
	_, err := DecodeToken(header + ".!!!.sig")
	if err == nil {
		t.Error("expected error for invalid payload base64")
	}
}

func TestDecodeToken_InvalidHeaderJSON(t *testing.T) {
	badHeader := base64.RawURLEncoding.EncodeToString([]byte("not json"))
	p, _ := json.Marshal(map[string]any{"sub": "user"})
	payload := base64.RawURLEncoding.EncodeToString(p)
	_, err := DecodeToken(badHeader + "." + payload + ".sig")
	if err == nil {
		t.Error("expected error for invalid header JSON")
	}
}

func TestDecodeToken_InvalidPayloadJSON(t *testing.T) {
	h, _ := json.Marshal(map[string]any{"alg": "HS256"})
	header := base64.RawURLEncoding.EncodeToString(h)
	badPayload := base64.RawURLEncoding.EncodeToString([]byte("not json"))
	_, err := DecodeToken(header + "." + badPayload + ".sig")
	if err == nil {
		t.Error("expected error for invalid payload JSON")
	}
}

func TestDecodeToken_IATHuman(t *testing.T) {
	token := makeUnsignedJWT(
		map[string]any{"alg": "HS256"},
		map[string]any{"iat": int64(1700000000)},
	)
	result, err := DecodeToken(token)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if _, ok := result.Payload["iat_human"]; !ok {
		t.Error("expected iat_human in payload")
	}
}

func TestDecodeToken_NBFHuman(t *testing.T) {
	token := makeUnsignedJWT(
		map[string]any{"alg": "HS256"},
		map[string]any{"nbf": int64(1700000000)},
	)
	result, err := DecodeToken(token)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if _, ok := result.Payload["nbf_human"]; !ok {
		t.Error("expected nbf_human in payload")
	}
}

func TestDecodeToken_ExpNotExpired(t *testing.T) {
	future := time.Now().Add(time.Hour).Unix()
	token := makeUnsignedJWT(
		map[string]any{"alg": "HS256"},
		map[string]any{"exp": future},
	)
	result, err := DecodeToken(token)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if result.Payload["expired"] != false {
		t.Errorf("expected expired=false, got %v", result.Payload["expired"])
	}
	if _, ok := result.Payload["exp_human"]; !ok {
		t.Error("expected exp_human in payload")
	}
}

func TestDecodeToken_ExpExpired(t *testing.T) {
	past := time.Now().Add(-time.Hour).Unix()
	token := makeUnsignedJWT(
		map[string]any{"alg": "HS256"},
		map[string]any{"exp": past},
	)
	result, err := DecodeToken(token)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if result.Payload["expired"] != true {
		t.Errorf("expected expired=true, got %v", result.Payload["expired"])
	}
	if result.Payload["expires_in"] != "expired" {
		t.Errorf("expected expires_in='expired', got %v", result.Payload["expires_in"])
	}
}

func TestDecodeToken_AlgNoneWarning(t *testing.T) {
	token := makeUnsignedJWT(
		map[string]any{"alg": "none", "typ": "JWT"},
		map[string]any{"sub": "user"},
	)
	result, err := DecodeToken(token)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if result.Warning == "" {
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

// --- VerifyToken ---

func TestVerifyToken_ValidToken(t *testing.T) {
	tokenStr, pubKeyPEM := makeSignedJWT(t)
	result, err := VerifyToken(context.Background(), tokenStr, "", pubKeyPEM, "")
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if !result.Valid {
		t.Errorf("expected valid=true, error=%q", result.Error)
	}
}

func TestVerifyToken_ExpiredToken(t *testing.T) {
	tokenStr, pubKeyPEM := makeExpiredSignedJWT(t)
	result, err := VerifyToken(context.Background(), tokenStr, "", pubKeyPEM, "")
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if result.Valid {
		t.Error("expected valid=false for expired token")
	}
}

func TestVerifyToken_WrongKey(t *testing.T) {
	tokenStr, _ := makeSignedJWT(t)
	_, wrongPEM := makeSignedJWT(t) // different key pair
	result, err := VerifyToken(context.Background(), tokenStr, "", wrongPEM, "")
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if result.Valid {
		t.Error("expected valid=false for wrong key")
	}
}

func TestVerifyToken_InvalidPEM(t *testing.T) {
	tokenStr, _ := makeSignedJWT(t)
	_, err := VerifyToken(context.Background(), tokenStr, "", "not a pem", "")
	if err == nil {
		t.Error("expected error for invalid PEM")
	}
}

func TestVerifyToken_IssuerMatch(t *testing.T) {
	tokenStr, pubKeyPEM := makeSignedJWT(t)
	result, err := VerifyToken(context.Background(), tokenStr, "", pubKeyPEM, "test-issuer")
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if !result.Valid {
		t.Errorf("expected valid=true with matching issuer, error=%q", result.Error)
	}
}

func TestVerifyToken_IssuerMismatch(t *testing.T) {
	tokenStr, pubKeyPEM := makeSignedJWT(t)
	result, err := VerifyToken(context.Background(), tokenStr, "", pubKeyPEM, "wrong-issuer")
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if result.Valid {
		t.Error("expected valid=false with mismatched issuer")
	}
}

func TestVerifyToken_InvalidJWKSUrl(t *testing.T) {
	tokenStr, _ := makeSignedJWT(t)
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	_, err := VerifyToken(ctx, tokenStr, "http://localhost:0/jwks", "", "")
	if err == nil {
		t.Error("expected error for unreachable JWKS URL")
	}
}

// --- advisory warning via DecodeToken ---

func TestDecodeToken_ES256_ProducesAdvisoryWarning(t *testing.T) {
	token := makeUnsignedJWT(map[string]any{"alg": "ES256"}, map[string]any{})
	result, err := DecodeToken(token)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if result.Warning == "" {
		t.Error("expected advisory warning for ES256 token")
	}
	if !strings.Contains(result.Warning, "P-256") {
		t.Errorf("ES256 warning should mention P-256, got %q", result.Warning)
	}
	if !strings.Contains(result.Warning, "ML-") {
		t.Errorf("ES256 warning should mention ML-DSA/ML-KEM after update, got %q", result.Warning)
	}
}

func TestDecodeToken_ES256LowerCase_ProducesAdvisoryWarning(t *testing.T) {
	// algAdvisoryWarning uses strings.ToUpper, so "es256" should still trigger.
	token := makeUnsignedJWT(map[string]any{"alg": "es256"}, map[string]any{})
	result, err := DecodeToken(token)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if result.Warning == "" {
		t.Error("expected advisory warning for lowercase es256 (case-insensitive match)")
	}
}

func TestDecodeToken_ES256K_NoAdvisoryWarning(t *testing.T) {
	// ES256K uses secp256k1 (Bitcoin's curve) -- NOT P-256. Must not produce a P-256 warning.
	token := makeUnsignedJWT(map[string]any{"alg": "ES256K"}, map[string]any{})
	result, err := DecodeToken(token)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if result.Warning != "" {
		t.Errorf("ES256K (secp256k1) should not trigger advisory warning, got %q", result.Warning)
	}
}

func TestDecodeToken_RS256_NoWarning(t *testing.T) {
	token := makeUnsignedJWT(map[string]any{"alg": "RS256"}, map[string]any{})
	result, err := DecodeToken(token)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if result.Warning != "" {
		t.Errorf("RS256 should not trigger advisory warning, got %q", result.Warning)
	}
}

func TestDecodeToken_EdDSA_ProducesAdvisoryWarning(t *testing.T) {
	token := makeUnsignedJWT(map[string]any{"alg": "EdDSA"}, map[string]any{})
	result, err := DecodeToken(token)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if result.Warning == "" {
		t.Error("expected advisory warning for EdDSA token")
	}
	if !strings.Contains(result.Warning, "Ed25519") {
		t.Errorf("EdDSA warning should mention Ed25519, got %q", result.Warning)
	}
}

func TestDecodeToken_ES384_SoftNote(t *testing.T) {
	token := makeUnsignedJWT(map[string]any{"alg": "ES384"}, map[string]any{})
	result, err := DecodeToken(token)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if result.Warning == "" {
		t.Error("expected soft advisory note for ES384")
	}
	if !strings.Contains(result.Warning, "interim") {
		t.Errorf("ES384 is interim, warning should contain 'interim', got %q", result.Warning)
	}
	if strings.Contains(result.Warning, "flagged") {
		t.Errorf("ES384 should not get strong ('flagged') warning, got %q", result.Warning)
	}
}

func TestDecodeToken_ES512_SoftNote(t *testing.T) {
	token := makeUnsignedJWT(map[string]any{"alg": "ES512"}, map[string]any{})
	result, err := DecodeToken(token)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if result.Warning == "" {
		t.Error("expected soft advisory note for ES512")
	}
	if !strings.Contains(result.Warning, "interim") {
		t.Errorf("ES512 is interim, warning should contain 'interim', got %q", result.Warning)
	}
}

func TestDecodeToken_AlgNone_UsesNoneWarning_NotAdvisory(t *testing.T) {
	// alg=none must trigger the existing "no signature" warning, not the advisory warning.
	// The advisory check runs first; "none" produces no advisory match, so the none-check fires.
	token := makeUnsignedJWT(map[string]any{"alg": "none"}, map[string]any{})
	result, err := DecodeToken(token)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if result.Warning == "" {
		t.Error("expected warning for alg=none")
	}
	if !strings.Contains(result.Warning, "no cryptographic signature") {
		t.Errorf("alg=none warning should mention 'no cryptographic signature', got %q", result.Warning)
	}
	if strings.Contains(result.Warning, "NSA") {
		t.Errorf("alg=none warning must not mention the NSA advisory, got %q", result.Warning)
	}
}

// --- advisory warning via VerifyToken (full token path) ---

func TestVerifyToken_ES256_ProducesAdvisoryWarning(t *testing.T) {
	// makeSignedJWT generates ES256 -- the advisory warning must come through
	// the full-token path in algAdvisoryWarning.
	tokenStr, pubKeyPEM := makeSignedJWT(t)
	result, err := VerifyToken(context.Background(), tokenStr, "", pubKeyPEM, "")
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if !result.Valid {
		t.Fatalf("expected valid=true, error=%q", result.Error)
	}
	if result.Warning == "" {
		t.Error("VerifyToken: expected advisory warning for ES256 token")
	}
	if !strings.Contains(result.Warning, "P-256") {
		t.Errorf("VerifyToken ES256 warning should mention P-256, got %q", result.Warning)
	}
}

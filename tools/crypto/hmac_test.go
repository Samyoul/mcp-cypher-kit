package crypto

import (
	"bytes"
	ghmac "crypto/hmac"
	"encoding/hex"
	"testing"
)

func TestCompute_SHA256(t *testing.T) {
	mac, err := Compute([]byte("hello world"), "sha256", []byte("my-secret"))
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if len(mac) == 0 {
		t.Error("expected non-empty MAC")
	}
}

func TestCompute_KnownVector_SHA256(t *testing.T) {
	// RFC 4231 test vector #1: key=0x0b*20, data="Hi There"
	key := bytes.Repeat([]byte{0x0b}, 20)
	mac, err := Compute([]byte("Hi There"), "sha256", key)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	want := "b0344c61d8db38535ca8afceaf0bf12b881dc200c9833da726e9376c2e32cff7"
	if hex.EncodeToString(mac) != want {
		t.Errorf("MAC mismatch: got %x, want %s", mac, want)
	}
}

func TestCompute_Equal_SameInput(t *testing.T) {
	mac1, _ := Compute([]byte("hello"), "sha256", []byte("secret"))
	mac2, _ := Compute([]byte("hello"), "sha256", []byte("secret"))
	if !ghmac.Equal(mac1, mac2) {
		t.Error("same input should produce equal MACs")
	}
}

func TestCompute_NotEqual_DifferentData(t *testing.T) {
	mac1, _ := Compute([]byte("hello"), "sha256", []byte("secret"))
	mac2, _ := Compute([]byte("world"), "sha256", []byte("secret"))
	if ghmac.Equal(mac1, mac2) {
		t.Error("different data should not produce equal MACs")
	}
}

func TestCompute_NotEqual_DifferentKey(t *testing.T) {
	mac1, _ := Compute([]byte("hello"), "sha256", []byte("key1"))
	mac2, _ := Compute([]byte("hello"), "sha256", []byte("key2"))
	if ghmac.Equal(mac1, mac2) {
		t.Error("different keys should not produce equal MACs")
	}
}

func TestCompute_Algorithms(t *testing.T) {
	for _, alg := range []string{"sha256", "sha512", "sha1"} {
		mac, err := Compute([]byte("data"), alg, []byte("key"))
		if err != nil {
			t.Fatalf("%s: unexpected error: %v", alg, err)
		}
		if len(mac) == 0 {
			t.Errorf("%s: expected non-empty MAC", alg)
		}
	}
}

func TestCompute_UnknownAlgorithm(t *testing.T) {
	_, err := Compute([]byte("data"), "md5", []byte("key"))
	if err == nil {
		t.Error("expected error for unknown algorithm")
	}
}

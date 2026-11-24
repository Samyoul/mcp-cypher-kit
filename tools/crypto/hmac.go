package crypto

import (
	"crypto/hmac"
	"crypto/sha1"
	"crypto/sha256"
	"crypto/sha512"
	"fmt"
	"hash"
)

// Compute returns an HMAC tag for data using the given algorithm and key.
func Compute(data []byte, algorithm string, key []byte) ([]byte, error) {
	h, err := newHMACHash(algorithm, key)
	if err != nil {
		return nil, err
	}
	h.Write(data)
	return h.Sum(nil), nil
}

func newHMACHash(algorithm string, key []byte) (hash.Hash, error) {
	switch algorithm {
	case "sha256":
		return hmac.New(sha256.New, key), nil
	case "sha512":
		return hmac.New(sha512.New, key), nil
	case "sha1":
		return hmac.New(sha1.New, key), nil
	default:
		return nil, fmt.Errorf("unknown algorithm %q: use sha256, sha512, or sha1", algorithm)
	}
}

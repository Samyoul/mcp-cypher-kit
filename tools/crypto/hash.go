package crypto

import (
	"crypto/sha1"
	"crypto/sha256"
	"crypto/sha512"
	"fmt"

	"golang.org/x/crypto/blake2b"
	"golang.org/x/crypto/sha3"
)

// AllAlgorithms lists the hash algorithms supported by HashData.
var AllAlgorithms = []string{"sha256", "sha512", "keccak256", "blake2b256"}

// HashData hashes b with the named algorithm and returns the digest bytes.
func HashData(b []byte, algorithm string) ([]byte, error) {
	switch algorithm {
	case "sha1":
		d := sha1.Sum(b)
		return d[:], nil
	case "sha256":
		d := sha256.Sum256(b)
		return d[:], nil
	case "sha384":
		d := sha512.Sum384(b)
		return d[:], nil
	case "sha512":
		d := sha512.Sum512(b)
		return d[:], nil
	case "keccak256":
		h := sha3.NewLegacyKeccak256()
		h.Write(b)
		return h.Sum(nil), nil
	case "blake2b256":
		h, err := blake2b.New256(nil)
		if err != nil {
			return nil, fmt.Errorf("blake2b256: %w", err)
		}
		h.Write(b)
		return h.Sum(nil), nil
	default:
		return nil, fmt.Errorf("unknown hash algorithm %q: use sha256, sha384, sha512, keccak256, or blake2b256", algorithm)
	}
}

// HashBytes is a convenience wrapper; returns nil on unknown algorithm.
func HashBytes(b []byte, algorithm string) []byte {
	d, _ := HashData(b, algorithm)
	return d
}

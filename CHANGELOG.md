# Changelog

## v1.0.0 — 2026-12-03

Initial release. 20 tools across five areas, exposed as a Model Context Protocol server.

### Hashing and authentication

- **hash** - SHA-256, SHA-512, Keccak-256, BLAKE2b-256; raw string, hex, or base64 input; multiple algorithms per call
- **hmac** - authenticated hashing with a secret from an env var; constant-time tag verification; SHA-256, SHA-512, SHA-1
- **merkle_verify** - verify leaf inclusion in a Merkle tree; sorted-pair mode for OpenZeppelin/Ethereum compatibility

### Web and PKI

- **cert_inspect** - inspect X.509 certificates from PEM, `hostname:port`, or URL; subject, SANs, key usage, fingerprints, expiry; chain support
- **jwks_fetch** - fetch a JWKS endpoint and return all public keys with PEM-encoded key material
- **jwt_decode** - decode a JWT without verifying the signature; human-readable timestamps
- **jwt_verify** - verify a JWT signature via JWKS URL or PEM public key; optional issuer check

### Key management

- **key_register / key_list / key_remove** - local key registry at `~/.config/mcp-cypher-kit/keys.json`; friendly names mapped to key references; GPG, SSH agent, Keychain, and env backends
- **key_discover** - auto-discover keys from GPG, SSH agent, and macOS Keychain; annotates expiry, git signing key, default key, and SSH identity file matches
- **key_sign / key_verify / key_encrypt / key_decrypt** - delegate cryptographic operations to native key handlers; key material never exposed
- **key_export** - export a public key from the registry as a PEM or PGP public key block

### File signing

- **file_sign** - hash a file and sign the digest with a registered key in one call; optional `sidecar=true` writes a `.sig.yaml` file containing the hash, signature, and public key
- **file_verify** - verify a file against a hash and signature; accepts `sidecar=true` to read all verification material from the `.sig.yaml` automatically; supports RSA, ECDSA, Ed25519, and GPG keys

### Metadata sanitisation

- **sanitise** - strip metadata from files without re-encoding; supports JPEG, PNG, GIF, TIFF, WebP, MP3, MP4/MOV, PDF, DOCX, XLSX, PPTX

### Steganography

- **stego_embed / stego_extract** - LSB steganography in PNG; one bit per RGB channel per pixel; visually indistinguishable; encrypt the payload first for meaningful privacy

### Resources

- `cypher-kit://version` - server version
- `cypher-kit://recipes` - practical examples for every tool including multi-tool workflows

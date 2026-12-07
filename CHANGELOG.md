# Changelog

## v1.2.0 : 2026-12-07

### NSA December 2026 advisory warnings

Eight tools now surface an `advisory_warning` field when a key or token uses a curve flagged by the NSA's December 2026 advisory. P-256, Ed25519, and X25519 are considered likely classically weakened; P-384 and P-521 are accepted as interim measures. Warnings are informational only, nothing is blocked or refused. Strong warnings recommend migrating to P-384/P-521 or using a hybrid pairing with ML-DSA/ML-KEM; soft notes suggest pairing with ML-DSA/ML-KEM or migrating to pure post-quantum.

Affected tools:

- **`jwt_decode`** and **`jwt_verify`** - ES256 and EdDSA get a strong warning; ES384/ES512 get a soft note; a new `Warning` field is included in `JWTVerifyResult`
- **`cert_inspect`** - ECDSA certs now include `public_key.curve`; `advisory_warning` added for P-256/Ed25519 (strong) and P-384/P-521 (soft)
- **`jwks_fetch`** - each key now includes `crv` and `advisory_warning` for affected curves
- **`key_discover`** - discovered keys include `advisory_warning` via a shared `AdvisoryWarningForAlgorithm` helper covering SSH wire types and GPG algorithm labels
- **`key_sign`** and **`file_sign`** - result includes `advisory_warning` when the signing key uses a flagged algorithm; resolved via a new `AlgorithmInspector` interface on key backends
- **`key_register`** - result includes `advisory_warning` if the registered key uses a flagged algorithm; registration is never blocked

### Internals

- `AlgorithmInspector` interface added to `keybackends`: `KeyAlgorithm(ref string) string`; implemented on `envAdapter`, `sshAgentAdapter`, and `gpgAdapter`
- `keys.Sign()` return signature extended to `([]byte, string, string, error)` to carry the detected algorithm alongside signature and key type
- Advisory warning string literals replaced with named constants in `toolhelp`: `CurveP256`, `CurveP384`, `CurveP521`, `CurveEd25519`, `CurveX25519`
- SSH wire type strings in `keybackends` replaced with `ssh.KeyAlgo*` constants from `x/crypto/ssh`

### Known limitations

- FIDO2-backed SSH keys (`sk-ssh-ed25519@openssh.com`, `sk-ecdsa-sha2-nistp256@openssh.com`) have vulnerable underlying algorithms but non-matching wire type strings, documented false negatives; no false positive risk on hybrid algorithm strings (no standardised hybrid identifiers exist in JWT, SSH, JWKS, or x509 contexts)

---

## v1.1.0 : 2026-12-05

### New features

- **`-info` flag** - displays an ASCII art banner with runtime environment details: version, Go runtime, OS/arch, key registry path with per-backend key count, GPG version, SSH agent version and loaded key count, Keychain availability, tool count, and docs link
- **`-version` flag** - now outputs a clean plain version string only, suitable for scripting and version checks
- **`uninstall.sh`** - new uninstall script at `scripts/uninstall.sh`; locates the binary, confirms the path, requires typing `YES` to proceed, strips the `mcp-cypher-kit` entry from all detected agent configs with timestamped backups, removes the binary, and separately prompts before deleting the key registry; supports `--dry-run`

### Changes

- `install.sh` and `uninstall.sh` moved into `scripts/`; install one-liner updated accordingly
- README: added Uninstall section with curl one-liner and `--dry-run` example; added `-info` screenshot

---

## v1.0.0 : 2026-12-03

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

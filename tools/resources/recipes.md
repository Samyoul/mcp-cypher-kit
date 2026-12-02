---
title: mcp-cypher-kit Recipes
date: 2026-12-02
tags:
  - mcp-cypher-kit
  - cryptography
  - go
  - mcp
---
# Recipes

Practical examples for every tool. Each snippet is a JSON object you can pass directly as tool arguments.

See [[projects/mcp-cypher-kit/README]] for parameter reference.

---

## Contents

- [[#Hashing]]
- [[#HMAC]]
- [[#Merkle tree]]
- [[#TLS certificates]]
- [[#JWT]]
- [[#Keys]]
- [[#Sanitise]]
- [[#Steganography]]
- [[#File signing]]
- [[#Multi-tool workflows]]

---

## Hashing

**Hash a string with all four algorithms at once**

```json
{ "data": "hello world" }
```

Omit `algorithms` to get sha256, sha512, keccak256, and blake2b256 in a single call.

**Get only specific algorithms**

```json
{ "data": "hello world", "algorithms": ["sha256", "keccak256"] }
```

**Get the keccak256 of an Ethereum ABI function selector**

```json
{
  "data": "transfer(address,uint256)",
  "algorithms": ["keccak256"]
}
```

The first 4 bytes of the hex output are the ABI selector used in raw calldata.

**Hash binary data supplied as base64**

```json
{
  "data": "<base64-encoded bytes>",
  "encoding": "base64",
  "algorithms": ["sha256"],
  "output_encoding": "base64"
}
```

---

## HMAC

The secret is read from an environment variable and never appears in the conversation.

**Compute a tag**

```json
{
  "data": "request body or message",
  "secret_env": "WEBHOOK_SECRET",
  "algorithm": "sha256"
}
```

**Verify an incoming webhook signature (GitHub / Stripe style)**

```json
{
  "data": "<raw request body>",
  "secret_env": "WEBHOOK_SECRET",
  "algorithm": "sha256",
  "tag": "<hex from X-Hub-Signature-256 or Stripe-Signature>"
}
```

The response includes `"valid": true` or `"valid": false` via constant-time comparison.

**Generate a tag in base64 for an outbound API request**

```json
{
  "data": "<request body>",
  "secret_env": "API_SIGNING_KEY",
  "output_encoding": "base64"
}
```

---

## Merkle tree

**Verify an NFT allowlist proof (OpenZeppelin / Ethereum compatible)**

```json
{
  "leaf": "abcdef1234...",
  "proof": [
    { "hash": "aabbcc...", "position": "right" },
    { "hash": "ddeeff...", "position": "left" }
  ],
  "root": "deadbeef...",
  "hash_algorithm": "keccak256",
  "sorted_pairs": true
}
```

`sorted_pairs: true` matches OpenZeppelin's `MerkleProof.sol`. All hashes are hex-encoded.

**Verify a sha256 Merkle proof (blockchain, certificate transparency)**

```json
{
  "leaf": "my-document-content",
  "leaf_is_raw": true,
  "proof": [
    { "hash": "aabbcc...", "position": "right" }
  ],
  "root": "deadbeef..."
}
```

`leaf_is_raw: true` accepts the unhashed payload and hashes it before traversal.

---

## TLS certificates

**Inspect a live TLS certificate**

```json
{ "cert": "example.com:443" }
```

Returns subject, issuer, SANs, key usage, SHA-256 fingerprint, and expiry.

**Inspect a PEM certificate or chain**

```json
{ "cert": "-----BEGIN CERTIFICATE-----\n...\n-----END CERTIFICATE-----" }
```

A chain returns `chain_length` and all certs in order.

**Inspect via URL**

```json
{ "cert": "https://example.com" }
```

---

## JWT

**Decode a token without verifying the signature**

```json
{ "token": "eyJhbGciOiJSUzI1NiJ9..." }
```

Returns the decoded header and payload with human-readable `exp`/`iat` timestamps. Use this first to confirm the `kid` and `alg` before attempting verification.

**Verify against a live JWKS endpoint**

```json
{
  "token": "eyJ...",
  "jwks_url": "https://your-auth-provider/.well-known/jwks.json",
  "issuer": "https://your-auth-provider/"
}
```

**Verify against a known public key (offline)**

```json
{
  "token": "eyJ...",
  "public_key_pem": "-----BEGIN PUBLIC KEY-----\n...\n-----END PUBLIC KEY-----"
}
```

**Fetch all keys at a JWKS endpoint**

```json
{ "url": "https://your-auth-provider/.well-known/jwks.json" }
```

Returns each key with `kid`, `alg`, `use`, and PEM-encoded public key material.

---

## Keys

Keys are registered once by name and referenced by that name in all subsequent operations. Key material stays in its backend (GPG keyring, ssh-agent, macOS Keychain, env var) and is never exposed.

**Step 1: discover available keys**

`key_discover` takes no required arguments. Example response:

```json
{
  "count": 3,
  "discovered": [
    {
      "name": "Alice <alice@example.com>",
      "fingerprint": "DEADBEEF01234567DEADBEEF01234567DEADBEEF",
      "type": "gpg",
      "algorithm": "ed25519",
      "created": "2024-03-01",
      "expires": "2026-03-01",
      "expired": false,
      "gpg": {
        "git_signing_key": true,
        "default_key": true,
        "git_identity": true
      }
    },
    {
      "name": "id_ed25519",
      "type": "ssh-agent",
      "algorithm": "ssh-ed25519",
      "fingerprint": "SHA256:abc123...",
      "ssh": {
        "identity_files": ["~/.ssh/id_ed25519"]
      }
    },
    {
      "name": "My API Key",
      "type": "keychain",
      "algorithm": "unknown"
    }
  ],
  "checked": ["gpg", "ssh-agent", "keychain"],
  "skipped": []
}
```

Use the `fingerprint` (GPG/SSH) or label (Keychain) as the `ref` in `key_register`.

**Step 2: register a key**

GPG (use fingerprint from `key_discover` or `gpg --list-keys`):
```json
{ "name": "my-gpg", "type": "gpg", "ref": "DEADBEEF01234567DEADBEEF01234567DEADBEEF" }
```

SSH agent (use the comment from `ssh-add -l`):
```json
{ "name": "my-ssh", "type": "ssh-agent", "ref": "my-key-comment" }
```

macOS Keychain:
```json
{ "name": "my-keychain", "type": "keychain", "ref": "My Keychain Label" }
```

Environment variable (for symmetric keys or API secrets):
```json
{ "name": "my-secret", "type": "env", "ref": "MY_SECRET_ENV_VAR" }
```

**List registered keys**

`key_list` takes no arguments. Example response:

```json
{
  "count": 2,
  "keys": [
    {
      "name": "my-gpg",
      "type": "gpg",
      "ref": "DEADBEEF01234567DEADBEEF01234567DEADBEEF",
      "description": "primary signing key",
      "added_at": "2026-12-02T10:00:00Z"
    },
    {
      "name": "my-ssh",
      "type": "ssh-agent",
      "ref": "id_ed25519",
      "added_at": "2026-12-02T10:05:00Z"
    }
  ]
}
```

**Remove a key**

```json
{ "name": "my-gpg" }
```

**Sign data**

```json
{ "key_name": "my-gpg", "data": "content to sign" }
```

Returns a hex-encoded signature.

**Verify a signature**

```json
{
  "key_name": "my-gpg",
  "data": "content to sign",
  "signature": "<hex from key_sign>"
}
```

**Encrypt plaintext**

```json
{ "key_name": "my-ssh", "data": "secret value", "encoding": "base64" }
```

**Decrypt ciphertext**

```json
{ "key_name": "my-ssh", "ciphertext": "<base64>", "encoding": "base64" }
```

---

## Sanitise

Strips privacy-sensitive metadata from a file without re-encoding or altering content. Supported: JPEG, PNG, GIF, TIFF, WebP, MP3, MP4/MOV, PDF, DOCX, XLSX, PPTX.

**Strip metadata before sharing a photo**

```json
{ "path": "/path/to/photo.jpg" }
```

Default output: `photo_sanitised.jpg` in the same directory (suffix appended before the extension). The response lists what was `stripped`, plus `size_before` and `size_after`.

**Overwrite in-place**

```json
{ "path": "/path/to/photo.jpg", "override": true }
```

**Write to a specific output path**

```json
{ "path": "/path/to/report.pdf", "output": "/path/to/report-public.pdf" }
```

---

## Steganography

Hides or extracts a message in the least-significant bits of a PNG's RGB channels. The image is visually unchanged. A 100x100 PNG carries ~3.7 KB of payload.

> [!warning] Sanitise before embedding
> Run `sanitise` on the carrier image _before_ `stego_embed`. Sanitising after will strip the LSB payload along with the metadata.

**Embed a text message via file path (written back in-place)**

```json
{ "path": "/path/to/carrier.png", "message": "Hidden message text" }
```

**Embed via base64 PNG (no file I/O)**

```json
{ "data": "<base64-encoded PNG>", "message": "Hidden message text" }
```

Returns the modified image as `data` (base64).

**Extract a message**

```json
{ "path": "/path/to/carrier.png" }
```

**Extract binary data as base64**

```json
{ "path": "/path/to/carrier.png", "message_encoding": "base64" }
```

---

## File signing

Sign a file and get back its hash and signature in one call.

**Sign a file**

```json
{ "path": "/path/to/artifact.tar.gz", "key_name": "release-key" }
```

Returns `hash`, `signature` (both hex), `hash_algorithm`, and `key_type`. Store the hash and signature alongside the artifact for later verification.

**Sign with a specific algorithm**

```json
{ "path": "/path/to/artifact.tar.gz", "key_name": "release-key", "hash_algorithm": "sha512" }
```

**Verify a file**

```json
{
  "path": "/path/to/artifact.tar.gz",
  "public_key_pem": "-----BEGIN PUBLIC KEY-----\n...\n-----END PUBLIC KEY-----",
  "hash": "<hex from file_sign>",
  "signature": "<hex from file_sign>"
}
```

`public_key_pem` is the public half of the signing key (PEM-encoded `PUBLIC KEY` or `RSA PUBLIC KEY` block). The verifier does not need a key registry entry. Returns `hash_match`, `signature_valid`, and `verified` (true only when both pass). `hash_match: false` means the file has been modified; `signature_valid: false` with `hash_match: true` means a key mismatch.

---

## Multi-tool workflows

### Verify a key rotation

After rotating signing keys, confirm old tokens are rejected and new ones are accepted.

1. Fetch the new JWKS to confirm the `kid` changed (`jwks_fetch`):
   ```json
   { "url": "https://auth.example.com/.well-known/jwks.json" }
   ```
2. Decode the old token to check its `kid` (`jwt_decode`):
   ```json
   { "token": "<old token>" }
   ```
3. Verify the old token against the new JWKS, expect `valid: false` (`jwt_verify`):
   ```json
   { "token": "<old token>", "jwks_url": "https://auth.example.com/.well-known/jwks.json" }
   ```
4. Verify a fresh token, expect `valid: true` (`jwt_verify`):
   ```json
   { "token": "<new token>", "jwks_url": "https://auth.example.com/.well-known/jwks.json" }
   ```

---

### Encrypt then embed a hidden message

1. Discover and register a key (`key_discover`, `key_register`):
   ```json
   { "name": "my-gpg", "type": "gpg", "ref": "<fingerprint>" }
   ```
2. Encrypt the message (`key_encrypt`):
   ```json
   { "key_name": "my-gpg", "data": "meet at the usual place", "encoding": "base64" }
   ```
3. Embed the ciphertext into a PNG (`stego_embed`):
   ```json
   { "path": "/path/to/carrier.png", "message": "<base64 ciphertext>", "message_encoding": "base64" }
   ```

To recover:

4. Extract from the PNG (`stego_extract`):
   ```json
   { "path": "/path/to/carrier.png", "message_encoding": "base64" }
   ```
5. Decrypt (`key_decrypt`):
   ```json
   { "key_name": "my-gpg", "ciphertext": "<base64 from step 4>", "encoding": "base64" }
   ```

---

### Watermark a distributed image

Embed a recipient-specific string before distributing. If the image leaks, extract the watermark to identify the source.

1. Sanitise the carrier first (`sanitise`):
   ```json
   { "path": "/path/to/image.png", "override": true }
   ```
2. Embed the watermark (`stego_embed`):
   ```json
   { "path": "/path/to/image.png", "message": "Licensed to: alice@example.com 2026-12-02" }
   ```
3. Confirm it's present (`stego_extract`):
   ```json
   { "path": "/path/to/image.png" }
   ```

---

### Sign and verify a release artifact

**On the signing machine:**
1. Discover keys and note the fingerprint (`key_discover`)
2. Register (`key_register`):
   ```json
   { "name": "release-key", "type": "gpg", "ref": "<fingerprint>" }
   ```
3. Sign the artifact in one call (`file_sign`):
   ```json
   { "path": "/path/to/artifact.tar.gz", "key_name": "release-key" }
   ```
   Returns `hash` and `signature` (both hex). Distribute these alongside the artifact, together with the PEM public key.

**On the verifying machine:**
1. Verify (`file_verify`):
   ```json
   {
     "path": "/path/to/artifact.tar.gz",
     "public_key_pem": "-----BEGIN PUBLIC KEY-----\n...\n-----END PUBLIC KEY-----",
     "hash": "<hex from file_sign>",
     "signature": "<hex from file_sign>"
   }
   ```
   No key registration needed on the verifier side.

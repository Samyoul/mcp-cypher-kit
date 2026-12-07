# MCP Cypher Kit 🐸

[![Tests](https://github.com/Samyoul/mcp-cypher-kit/actions/workflows/ci.yml/badge.svg)](https://github.com/Samyoul/mcp-cypher-kit/actions/workflows/ci.yml)
[![Lint](https://github.com/Samyoul/mcp-cypher-kit/actions/workflows/lint.yml/badge.svg)](https://github.com/Samyoul/mcp-cypher-kit/actions/workflows/lint.yml)
[![GitHub release](https://img.shields.io/github/release/Samyoul/mcp-cypher-kit.svg)](https://github.com/Samyoul/mcp-cypher-kit/releases/latest)
[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](LICENSE)

A Go MCP server that brings cryptographic operations into AI assistants, without compromising your keys.

Drop it into Claude Desktop, Claude Code, Cursor, or any MCP-compatible agent and call crypto primitives inline, without leaving your environment and without exposing key material to the AI.

![mcp-cypher-kit -info output](.github/assets/screenshot.png)

## Security model

Cryptographic tools are only as trustworthy as how they handle your keys. MCP Cypher Kit is built around one principle: **key material never leaves its native backend**.

When you sign, verify, encrypt, or decrypt, the operation is delegated to your GPG keyring, SSH agent, or macOS Keychain. The AI sees the result (a signature, a ciphertext, a verification outcome, a public key ) but never the key itself. Keys are referenced by name in a local registry; the registry stores only a fingerprint or backend reference, never key material.

**What this means in practice:**

- An AI assistant using this tool cannot exfiltrate your private keys
- Signing a file with your GPG key works the same way as `git commit -S`, the key stays in gpg-agent
- HMAC secrets are read from environment variables by name; they never pass through the conversation
- Constant-time comparison is used for HMAC tag verification, preventing timing attacks

**NSA Dec 2026 advisory warnings:** many tools surface an `advisory_warning` field when a key or token uses a curve flagged by the NSA's December 2026 advisory. P-256, Ed25519, and X25519 are considered likely classically weakened; P-384 and P-521 are accepted as interim measures. Warnings are informational only, nothing is blocked or refused. Affected tools: `jwt_decode`, `jwt_verify`, `cert_inspect`, `jwks_fetch`, `key_discover`, `key_register`, `key_sign`, `file_sign`.

**Verified installs:** the installation script downloads a SHA256 checksum alongside the binary and verifies it before writing anything to disk. Releases are built reproducibly via GitHub Actions and all artifacts are published with checksums.

**Open and auditable:** MIT licensed, with a [responsible disclosure policy](SECURITY.md). The sub-packages (`tools/crypto`, `tools/web`, `tools/keys`) are pure Go with no MCP dependency, the cryptographic logic can be read and audited independently of the server layer.

## Contents

- [Install](#install)
  - [Upgrade](#upgrade)
  - [Uninstall](#uninstall)
- [Agent configuration](#agent-configuration)
- [Recipes](#recipes)
- [Tools](#tools)
  - [Cryptographic primitives](#cryptographic-primitives)
  - [Web / PKI](#web--pki)
  - [Key management](#key-management)
  - [File signing](#file-signing)
  - [Privacy](#privacy)
- [Key backends](#key-backends)
- [Architecture](#architecture)

---

## Install

```bash
curl -sfL https://raw.githubusercontent.com/Samyoul/mcp-cypher-kit/master/scripts/install.sh | bash
```

The script downloads the correct binary for your OS and architecture, verifies the SHA256 checksum, installs it to `~/.local/bin`, and automatically configures any supported AI agents it finds.

The installer auto-configures the following agents if detected:
- Claude Desktop
- Claude Code
- Cursor
- Windsurf
- Zed
- VS Code (Continue)
- Cline

Any other MCP-compatible agent can be configured manually. See [Agent configuration](#agent-configuration) below.

Check the installed version at any time:

```bash
mcp-cypher-kit -version
```

### Upgrade

```bash
curl -sfL https://raw.githubusercontent.com/Samyoul/mcp-cypher-kit/master/scripts/install.sh | bash -s -- --upgrade
```

Replaces the binary with the latest release and leaves all agent configs untouched.

### Uninstall

```bash
curl -sfL https://raw.githubusercontent.com/Samyoul/mcp-cypher-kit/master/scripts/uninstall.sh | bash
```

The script locates the binary, shows you exactly what will be removed, and requires you to type `YES` to proceed. It backs up all agent configs before modifying them and prompts separately before deleting the key registry (`~/.config/mcp-cypher-kit/`).

Use `--dry-run` to preview without making any changes:

```bash
curl -sfL https://raw.githubusercontent.com/Samyoul/mcp-cypher-kit/master/scripts/uninstall.sh | bash -s -- --dry-run
```

### Build from source

Requires Go 1.21+.

```bash
git clone https://github.com/Samyoul/mcp-cypher-kit
cd mcp-cypher-kit
go build -ldflags "-X main.version=$(git describe --tags)" -o mcp-cypher-kit .
```

---

## Agent configuration

The install script handles agent configuration automatically. If you need to configure manually, add the following to your agent's MCP server config:

```json
{
  "mcpServers": {
    "mcp-cypher-kit": {
      "command": "/path/to/mcp-cypher-kit",
      "args": []
    }
  }
}
```

Config file locations:

| Agent | Config file |
|---|---|
| Claude Desktop (macOS) | `~/Library/Application Support/Claude/claude_desktop_config.json` |
| Claude Desktop (Linux) | `~/.config/Claude/claude_desktop_config.json` |
| Claude Code | `~/.claude/settings.json` |
| Cursor | `~/.cursor/mcp.json` |
| Windsurf | `~/.codeium/windsurf/mcp_config.json` |
| Zed | `~/.config/zed/settings.json` (uses `context_servers` key) |
| Continue | `~/.continue/config.json` |

Restart the agent after editing its config.

---

## Recipes

A few examples to show what working with cypher-kit looks like in practice. See [tools/resources/recipes.md](tools/resources/recipes.md) for the full set including multi-tool workflows.

### Sign and verify a release artifact
After creating an artifact sign and release it and then verify it on another machine (`file_sign` / `file_verify`)

Signing:
```json
{ "tool": "file_sign", "path": "/path/to/artifact.tar.gz", "key_name": "release-key", "sidecar": true }
```

Verification (sidecar carries the hash, signature, and public key, no extra files needed):
```json
{ "tool": "file_verify", "path": "/path/to/artifact.tar.gz", "sidecar": true }
```

### Watermark an image before distribution (`sanitise` + `stego_embed`)

Sanitise first to strip existing metadata, then embed a recipient-specific string invisibly into the PNG. If the image leaks, extract the watermark to identify the source.

```json
{ "tool": "sanitise", "path": "/path/to/image.png", "override": true }
```
```json
{ "tool": "stego_embed", "path": "/path/to/image.png", "message": "Licensed to: alice@example.com 2026-12-03" }
```

### Verify an incoming webhook signature (`hmac`)

```json
{
  "tool": "hmac",
  "data": "<raw request body>",
  "secret_env": "WEBHOOK_SECRET",
  "algorithm": "sha256",
  "tag": "<hex from X-Hub-Signature-256>"
}
```

Returns `"valid": true` or `"valid": false` via constant-time comparison. The secret never appears in the conversation.

### Verify a JWT against a live JWKS endpoint (`jwt_verify`)

```json
{
  "tool": "jwt_verify",
  "token": "eyJ...",
  "jwks_url": "https://your-auth-provider/.well-known/jwks.json",
  "issuer": "https://your-auth-provider/"
}
```

---

## Tools

### Cryptographic primitives

#### `hash`

Hash data with one or more algorithms in a single call.

- `data`: raw string, hex (`encoding: hex`), or base64 (`encoding: base64`)
- `algorithms`: subset of `sha256`, `sha512`, `keccak256`, `blake2b256`; defaults to all four
- `output_encoding`: `hex` (default) or `base64`

`keccak256` is Ethereum-compatible (not SHA3-256). `blake2b256` is BLAKE2b-256.

#### `hmac`

Authenticated hash with a secret from an environment variable. The secret is never passed as a tool argument.

- `data`: input data
- `secret_env`: name of the env var containing the secret
- `algorithm`: `sha256` (default), `sha512`, `sha1`
- `tag` (optional): hex-encoded tag to verify; uses constant-time comparison

#### `merkle_verify`

Verify a Merkle proof.

- `leaf`: hex-encoded leaf hash, or raw data if `leaf_is_raw: true`
- `proof`: array of `{ "hash": "hex...", "position": "left" | "right" }`
- `root`: expected root (hex)
- `hash_algorithm`: `sha256` (default) or `keccak256`
- `sorted_pairs`: if `true`, sort each pair before hashing; matches OpenZeppelin `MerkleProof.sol`

Returns `valid`, `computed_root`, and a `steps` array showing the full computation path.

---

### Web / PKI

#### `cert_inspect`

Inspect an X.509 certificate.

- `cert`: PEM string, `hostname:port` (fetches live TLS cert), or a URL

A single certificate returns a flat map. A PEM chain returns `chain_length` and a `certs` array. ECDSA certs include `public_key.curve`; an `advisory_warning` field is added for P-256, Ed25519 (strong), and P-384/P-521 (soft note).

#### `jwks_fetch`

Fetch a JWKS endpoint and return all public keys with metadata and PEM-encoded key material.

- `url`: the JWKS endpoint URL

Each key includes `crv` (curve name) and `advisory_warning` for curves affected by the NSA Dec 2026 advisory.

#### `jwt_decode`

Decode a JWT without verifying the signature. Returns header, payload, and raw base64url parts. Timestamps (`iat`, `exp`) are annotated with human-readable equivalents and an `expired` flag. Warns on `alg: none`. Sets `warning` for NSA-flagged algorithms (ES256, EdDSA = strong; ES384, ES512 = soft note).

- `token`: raw JWT string

#### `jwt_verify`

Verify a JWT signature. Validates signature, `exp`, `nbf`, and `iss` (if `issuer` provided). Sets `warning` for NSA-flagged algorithms.

- `token`: raw JWT string
- `jwks_url` OR `public_key_pem`: exactly one is required
- `issuer` (optional): expected issuer for `iss` claim validation

Supported algorithms: RS256/384/512, ES256/384/512, EdDSA.

---

### Key management

The key registry maps friendly names to key references, stored at `~/.config/mcp-cypher-kit/keys.json`. Key material is never stored - only the reference (fingerprint, env var name, etc.) and backend type.

#### `key_discover`

Auto-discover keys from GPG keyring, SSH agent, and macOS Keychain. Returns discovered keys with annotations:

- `gpg.git_signing_key: true`: matches `git config user.signingkey`
- `gpg.default_key: true`: matches `default-key` in `gpg.conf`
- `gpg.git_identity: true`: UID contains `git config user.email`
- `ssh.identity_files`: SSH agent keys matched against `~/.ssh/config` IdentityFile entries
- `expired: true`: key is past its expiry date
- `advisory_warning`: set for keys using NSA-flagged algorithms

**GPG passphrase preflight:** before signing, the GPG backend checks whether the key has a passphrase and whether gpg-agent has it cached. Returns a clear error rather than a cryptic batch-mode failure.

#### `key_register`

Register a named key reference.

- `name`: friendly name
- `backend`: `gpg`, `ssh`, `keychain`, or `env`
- `ref`: key identifier - GPG fingerprint, SSH key comment, Keychain label, or env var name

Returns `advisory_warning` if the registered key uses an NSA-flagged algorithm. Registration is never blocked.

#### `key_list`

List all registered keys with their backend and ref.

#### `key_remove`

Remove a registered key by name.

#### `key_export`

Export a public key from the registry as a PEM block or PGP public key block.

- `name`: registered key name

#### `key_sign`

Sign data using a registered key. Delegates to the native backend handler.

- `name`: registered key name
- `data`: data to sign
- `input_encoding` / `output_encoding`: `raw`, `hex`, `base64`

Returns `advisory_warning` if the key uses an NSA-flagged algorithm.

#### `key_verify`

Verify a signature using a registered key.

- `name`, `data`, `signature`, encoding options

#### `key_encrypt`

Encrypt data to a registered key.

- `name`, `data`, encoding options

#### `key_decrypt`

Decrypt data using a registered key.

- `name`, `data`, encoding options

---

### File signing

#### `file_sign`

Hash a file and sign the digest with a registered key in a single call.

- `path`: input file path
- `key_name`: registered key name
- `hash_algorithm` (optional): `sha256` (default), `sha512`, `keccak256`, `blake2b256`
- `sidecar` (optional bool): write a `.sig.yaml` file alongside the input containing the hash, signature, and exported public key

Returns `hash` (hex), `signature` (hex), `hash_algorithm`, `key_type`, and `advisory_warning` if the key uses an NSA-flagged algorithm.

#### `file_verify`

Verify a file against a hash and signature. No key registry entry needed on the verifier side.

- `path`: file path to verify
- `public_key_pem`: PEM-encoded public key (RSA, ECDSA, Ed25519) or PGP public key block
- `hash`: expected hex-encoded hash
- `signature`: hex-encoded signature
- `hash_algorithm` (optional): defaults to `sha256`
- `sidecar` (optional bool): read all verification material from the `.sig.yaml` sidecar automatically
- `sidecar_path` (optional): explicit path to the sidecar file

Returns `hash_match`, `signature_valid`, and `verified`.

---

### Privacy

#### `sanitise`

Strip metadata from a file without re-encoding.

- `path`: input file path
- `output` (optional): custom output path; defaults to `<stem>_sanitised.<ext>` in the same directory
- `override` (optional bool): overwrite the original file in place

| Format | Stripped |
|---|---|
| JPEG | EXIF, XMP, IPTC, comments |
| PNG | tEXt, iTXt, zTXt, tIME, eXIf |
| GIF | Comment Extension blocks |
| TIFF | EXIF sub-IFD, GPS sub-IFD, XMP, IPTC, ImageDescription, Make, Model, Software, DateTime, Artist, HostComputer, Copyright |
| WebP | EXIF and XMP chunks |
| MP3 | ID3v2 header tag, ID3v1 trailer tag |
| MP4/MOV | `udta` and `meta` atoms zeroed; `mvhd`/`tkhd` timestamps cleared |
| PDF | Info dictionary fields, catalog XMP stream |
| DOCX/XLSX/PPTX | `docProps/core.xml`, `docProps/app.xml`, embedded thumbnails |

#### `stego_embed`

Embed a message into a PNG using LSB steganography. One bit per R, G, B channel per pixel; 32-bit length header. A 100x100 PNG carries ~3.7 KB. Visually indistinguishable. Encrypt the message first for meaningful privacy.

- `image_path`: path to the carrier PNG
- `message`: the message to embed (base64-encoded)
- `output_path` (optional)

#### `stego_extract`

Extract a message previously embedded with `stego_embed`.

- `image_path`: path to the stego PNG

---

## Key backends

| Backend | What it is | Operations |
|---|---|---|
| `gpg` | GPG keyring; delegates via `gpg` binary | sign, verify, encrypt, decrypt, discover, export |
| `ssh` | SSH agent (`ssh-agent` socket) | sign, verify, discover, export |
| `env` | Key material in an environment variable | sign, verify, encrypt, decrypt, export |

---

## Architecture

```
main.go              - stdio MCP server entry point
tools/
  register.go        - registers all tools with the MCP server
  resources.go       - MCP resources (version, recipes)
  crypto.go          - hash, hmac, merkle_verify adapters
  web.go             - cert_inspect, jwks_fetch, jwt_decode, jwt_verify adapters
  keys.go            - key_register/list/remove/export, key_sign/verify/encrypt/decrypt, key_discover, file_sign/verify adapters
  sanitise.go        - sanitise adapter
  stego.go           - stego_embed, stego_extract adapters
  crypto/            - pure Go: hashing, HMAC, Merkle
  web/               - pure Go: JWT, JWKS, cert parsing
  keys/              - pure Go: registry, ops, discovery
  keybackends/       - GPG, SSH agent, Keychain, env backends
  sanitise/          - format-specific strip logic
  stego/             - LSB PNG steganography
```

The sub-packages (`tools/crypto`, `tools/web`, etc.) are pure Go with no MCP dependency. The MCP adapter layer lives only at `tools/*.go`.

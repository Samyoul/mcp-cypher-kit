#!/usr/bin/env bash
set -euo pipefail

# ── constants ──────────────────────────────────────────────────────────────────
REPO="Samyoul/mcp-cypher-kit"
BINARY="mcp-cypher-kit"
RELEASES_API="https://api.github.com/repos/${REPO}/releases/latest"
DOWNLOAD_BASE="https://github.com/${REPO}/releases/download"
DEFAULT_INSTALL_DIR="${HOME}/.local/bin"

# ── flags ──────────────────────────────────────────────────────────────────────
DRY_RUN=false
UPGRADE=false
PINNED_VERSION=""
INSTALL_DIR="${DEFAULT_INSTALL_DIR}"

while [[ $# -gt 0 ]]; do
  case "$1" in
    --dry-run)       DRY_RUN=true ;;
    --upgrade)       UPGRADE=true ;;
    --version)       PINNED_VERSION="$2"; shift ;;
    --install-dir)   INSTALL_DIR="$2"; shift ;;
    *) echo "Unknown flag: $1" >&2; exit 1 ;;
  esac
  shift
done

# ── helpers ────────────────────────────────────────────────────────────────────
log()  { printf '  %s\n' "$*"; }
ok()   { printf '✓ %s\n' "$*"; }
warn() { printf '! %s\n' "$*" >&2; }
die()  { printf '✗ %s\n' "$*" >&2; exit 1; }

run() {
  if $DRY_RUN; then
    printf '[dry-run] %s\n' "$*"
  else
    "$@"
  fi
}

section() { printf '\n── %s\n' "$1"; }

# ── stage 2: preflight ─────────────────────────────────────────────────────────
section "Preflight"

if command -v curl &>/dev/null; then
  DOWNLOADER="curl"
elif command -v wget &>/dev/null; then
  DOWNLOADER="wget"
else
  die "curl or wget is required"
fi
ok "downloader: ${DOWNLOADER}"

command -v python3 &>/dev/null || die "python3 is required"
ok "python3 available"

# ── stage 3: resolve binary ────────────────────────────────────────────────────
section "Resolving binary"

RAW_OS=$(uname -s | tr '[:upper:]' '[:lower:]')
RAW_ARCH=$(uname -m)

case "$RAW_OS" in
  darwin)              OS="darwin" ;;
  linux)               OS="linux" ;;
  mingw*|cygwin*|msys) OS="windows" ;;
  *) die "Unsupported OS: ${RAW_OS}" ;;
esac

case "$RAW_ARCH" in
  x86_64)        ARCH="amd64" ;;
  aarch64|arm64) ARCH="arm64" ;;
  *) die "Unsupported architecture: ${RAW_ARCH}" ;;
esac

ASSET="${BINARY}_${OS}_${ARCH}"
[[ "$OS" == "windows" ]] && ASSET="${ASSET}.exe"

if [[ -n "$PINNED_VERSION" ]]; then
  VERSION="$PINNED_VERSION"
else
  log "Fetching latest release from GitHub..."
  VERSION=$(python3 - <<PYEOF
import urllib.request, json, sys
try:
    with urllib.request.urlopen("${RELEASES_API}") as r:
        print(json.load(r)["tag_name"])
except Exception as e:
    sys.exit(f"Failed to fetch latest release: {e}")
PYEOF
)
fi

[[ -z "$VERSION" ]] && die "Could not determine release version"
ok "version: ${VERSION}"
ok "asset:   ${ASSET}"

DOWNLOAD_URL="${DOWNLOAD_BASE}/${VERSION}/${ASSET}"
CHECKSUMS_URL="${DOWNLOAD_BASE}/${VERSION}/SHA256SUMS"

# ── stage 4: download and install ─────────────────────────────────────────────
section "Downloading"

TMP_DIR=$(mktemp -d)
trap 'rm -rf "${TMP_DIR}"' EXIT

TMP_BIN="${TMP_DIR}/${BINARY}"
TMP_SUMS="${TMP_DIR}/SHA256SUMS"

download() {
  local url="$1" dest="$2"
  if [[ "$DOWNLOADER" == "curl" ]]; then
    curl -sfL "$url" -o "$dest"
  else
    wget -qO "$dest" "$url"
  fi
}

sha256() {
  if command -v sha256sum &>/dev/null; then
    sha256sum "$1" | awk '{print $1}'
  else
    shasum -a 256 "$1" | awk '{print $1}'
  fi
}

log "Downloading ${ASSET}..."
download "$DOWNLOAD_URL" "$TMP_BIN"
ok "Downloaded"

log "Verifying checksum..."
download "$CHECKSUMS_URL" "$TMP_SUMS"

EXPECTED=$(grep "${ASSET}" "$TMP_SUMS" | awk '{print $1}')
[[ -z "$EXPECTED" ]] && die "Asset not found in SHA256SUMS"

ACTUAL=$(sha256 "$TMP_BIN")
[[ "$EXPECTED" != "$ACTUAL" ]] && die "Checksum mismatch (expected ${EXPECTED}, got ${ACTUAL})"
ok "Checksum verified"

section "Installing"

run mkdir -p "$INSTALL_DIR"
run cp "$TMP_BIN" "${INSTALL_DIR}/${BINARY}"
run chmod +x "${INSTALL_DIR}/${BINARY}"
ok "Installed to ${INSTALL_DIR}/${BINARY}"

if ! $DRY_RUN; then
  INSTALLED_VERSION=$("${INSTALL_DIR}/${BINARY}" -version 2>&1) \
    || die "Binary installed but failed to run"
  ok "Binary works: ${INSTALLED_VERSION}"
fi

# ── stage 5: PATH check ────────────────────────────────────────────────────────
section "PATH check"

if echo ":${PATH}:" | grep -q ":${INSTALL_DIR}:"; then
  ok "${INSTALL_DIR} is on PATH"
else
  warn "${INSTALL_DIR} is not on PATH"
  case "${SHELL:-}" in
    */zsh)  SHELL_RC="${HOME}/.zshrc" ;;
    */bash) SHELL_RC="${HOME}/.bashrc" ;;
    *)      SHELL_RC="your shell rc file" ;;
  esac
  printf '\n  Add this line to %s:\n\n' "$SHELL_RC"
  printf '    export PATH="$PATH:%s"\n\n' "$INSTALL_DIR"
fi

# ── skip agent config if --upgrade ────────────────────────────────────────────
if $UPGRADE; then
  printf '\n── Summary\n'
  ok "Binary updated to ${VERSION}"
  echo "  Agent configs unchanged (--upgrade)"
  exit 0
fi

# ── stage 6: detect agents ─────────────────────────────────────────────────────
section "Detecting agents"

DETECTED_AGENTS=()

detect_agent() {
  local name="$1" config="$2" schema="$3"
  config="${config/#\~/$HOME}"
  if [[ -f "$config" ]]; then
    ok "Found: ${name}"
    log "       ${config}"
    DETECTED_AGENTS+=("${name}|${config}|${schema}")
  else
    log "Not found: ${name}"
  fi
}

if [[ "$OS" == "darwin" ]]; then
  detect_agent "Claude Desktop" \
    "~/Library/Application Support/Claude/claude_desktop_config.json" \
    "mcpServers_object"
  detect_agent "Cline" \
    "~/Library/Application Support/Code/User/globalStorage/saoudrizwan.claude-dev/settings/cline_mcp_settings.json" \
    "mcpServers_object"
else
  detect_agent "Claude Desktop" \
    "~/.config/Claude/claude_desktop_config.json" \
    "mcpServers_object"
  detect_agent "Cline" \
    "~/.config/Code/User/globalStorage/saoudrizwan.claude-dev/settings/cline_mcp_settings.json" \
    "mcpServers_object"
fi

if command -v claude &>/dev/null; then
  ok "Found: Claude Code"
  log "       (claude CLI)"
  DETECTED_AGENTS+=("Claude Code||claude_code")
elif [[ -f "${HOME}/.claude/settings.json" ]]; then
  ok "Found: Claude Code (no claude CLI, patching settings.json)"
  log "       ${HOME}/.claude/settings.json"
  DETECTED_AGENTS+=("Claude Code|${HOME}/.claude/settings.json|mcpServers_object")
else
  log "Not found: Claude Code"
fi
detect_agent "Cursor"     "~/.cursor/mcp.json"                  "mcpServers_object"
detect_agent "Windsurf"   "~/.codeium/windsurf/mcp_config.json" "mcpServers_object"
detect_agent "Zed"        "~/.config/zed/settings.json"         "zed_context_servers"
detect_agent "Continue"   "~/.continue/config.json"             "mcpServers_array"

if [[ ${#DETECTED_AGENTS[@]} -eq 0 ]]; then
  warn "No AI agents detected -- configure manually, see README"
fi

# ── stage 7: patch agent configs ──────────────────────────────────────────────
if [[ ${#DETECTED_AGENTS[@]} -gt 0 ]]; then
  section "Configuring agents"

  BINARY_PATH="${INSTALL_DIR}/${BINARY}"

  patch_mcpservers_object() {
    python3 - "$1" "$BINARY_PATH" <<'PYEOF'
import json, sys
path, binary = sys.argv[1], sys.argv[2]
try:
    with open(path) as f:
        cfg = json.load(f)
except (json.JSONDecodeError, ValueError):
    cfg = {}
cfg.setdefault("mcpServers", {})
cfg["mcpServers"]["mcp-cypher-kit"] = {"command": binary, "args": []}
with open(path, "w") as f:
    json.dump(cfg, f, indent=2)
    f.write("\n")
PYEOF
  }

  patch_zed_context_servers() {
    python3 - "$1" "$BINARY_PATH" <<'PYEOF'
import json, sys
path, binary = sys.argv[1], sys.argv[2]
try:
    with open(path) as f:
        cfg = json.load(f)
except (json.JSONDecodeError, ValueError):
    cfg = {}
cfg.setdefault("context_servers", {})
cfg["context_servers"]["mcp-cypher-kit"] = {"command": {"path": binary, "args": []}}
with open(path, "w") as f:
    json.dump(cfg, f, indent=2)
    f.write("\n")
PYEOF
  }

  configure_claude_code() {
    local binary_path="$1"
    # Remove from claude mcp add registry (idempotent)
    claude mcp remove "mcp-cypher-kit" -s user 2>/dev/null || true
    # Clean up legacy settings.json entry if present
    local settings="${HOME}/.claude/settings.json"
    if [[ -f "$settings" ]]; then
      python3 - "$settings" <<'PYEOF'
import json, sys
path = sys.argv[1]
try:
    with open(path) as f:
        cfg = json.load(f)
except (json.JSONDecodeError, ValueError):
    sys.exit(0)
servers = cfg.get("mcpServers", {})
if "mcp-cypher-kit" not in servers:
    sys.exit(0)
del servers["mcp-cypher-kit"]
if not servers:
    cfg.pop("mcpServers", None)
with open(path, "w") as f:
    json.dump(cfg, f, indent=2)
    f.write("\n")
PYEOF
    fi
    claude mcp add "mcp-cypher-kit" "$binary_path" -s user
  }

  patch_mcpservers_array() {
    python3 - "$1" "$BINARY_PATH" <<'PYEOF'
import json, sys
path, binary = sys.argv[1], sys.argv[2]
try:
    with open(path) as f:
        cfg = json.load(f)
except (json.JSONDecodeError, ValueError):
    cfg = {}
cfg.setdefault("mcpServers", [])
cfg["mcpServers"] = [s for s in cfg["mcpServers"] if s.get("name") != "mcp-cypher-kit"]
cfg["mcpServers"].append({"name": "mcp-cypher-kit", "command": binary, "args": []})
with open(path, "w") as f:
    json.dump(cfg, f, indent=2)
    f.write("\n")
PYEOF
  }

  for entry in "${DETECTED_AGENTS[@]}"; do
    IFS='|' read -r name config schema <<< "$entry"
    log "Patching ${name}..."
    if [[ -n "$config" ]]; then
      run cp "$config" "${config}.bak"
    fi
    case "$schema" in
      claude_code)         run configure_claude_code "$BINARY_PATH" ;;
      mcpServers_object)   run patch_mcpservers_object "$config" ;;
      zed_context_servers) run patch_zed_context_servers "$config" ;;
      mcpServers_array)    run patch_mcpservers_array "$config" ;;
    esac
    ok "Configured ${name}"
  done
fi

# ── stage 8: summary ───────────────────────────────────────────────────────────
section "Summary"
printf '  %-12s %s (%s)\n' "Binary:" "${INSTALL_DIR}/${BINARY}" "${VERSION}"
printf '  %-12s %d configured\n' "Agents:" "${#DETECTED_AGENTS[@]}"
if [[ ${#DETECTED_AGENTS[@]} -gt 0 ]]; then
  echo
  warn "Restart any configured agents to pick up the new server"
fi
echo

#!/usr/bin/env bash
set -euo pipefail

# ── constants ──────────────────────────────────────────────────────────────────
BINARY="mcp-cypher-kit"
CONFIG_DIR="${HOME}/.config/mcp-cypher-kit"

# ── flags ──────────────────────────────────────────────────────────────────────
DRY_RUN=false

while [[ $# -gt 0 ]]; do
  case "$1" in
    --dry-run) DRY_RUN=true ;;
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

TIMESTAMP=$(date -u +%Y%m%d-%H%M%S)

# ── stage 1: locate binary ─────────────────────────────────────────────────────
section "Locating binary"

BIN_PATH=""

# Check common install locations first, then fall back to PATH
for candidate in \
  "${HOME}/.local/bin/${BINARY}" \
  "/usr/local/bin/${BINARY}" \
  "/usr/bin/${BINARY}"
do
  if [[ -f "$candidate" ]]; then
    BIN_PATH="$candidate"
    break
  fi
done

# Fall back to whatever is on PATH
if [[ -z "$BIN_PATH" ]] && command -v "$BINARY" &>/dev/null; then
  BIN_PATH=$(command -v "$BINARY")
fi

if [[ -z "$BIN_PATH" ]]; then
  die "${BINARY} not found in common locations or PATH"
fi

ok "Found binary: ${BIN_PATH}"

# ── stage 2: confirm ───────────────────────────────────────────────────────────
section "Confirm uninstall"

printf '\n'
printf '  This will:\n'
printf '    - Remove the binary at %s\n' "$BIN_PATH"
printf '    - Strip mcp-cypher-kit from all detected agent configs\n'
printf '    - Optionally delete %s (key registry)\n' "$CONFIG_DIR"
printf '\n'

if $DRY_RUN; then
  warn "Dry-run mode -- no changes will be made"
else
  read -r -p "  Type YES to continue: " CONFIRM
  printf '\n'
  if [[ "$CONFIRM" != "YES" ]]; then
    die "Uninstall cancelled"
  fi
fi

# ── stage 3: detect agents ─────────────────────────────────────────────────────
section "Detecting agents"

RAW_OS=$(uname -s | tr '[:upper:]' '[:lower:]')
case "$RAW_OS" in
  darwin)              OS="darwin" ;;
  linux)               OS="linux" ;;
  mingw*|cygwin*|msys) OS="windows" ;;
  *) OS="unknown" ;;
esac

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

detect_agent "Claude Code" "~/.claude/settings.json"              "mcpServers_object"
detect_agent "Cursor"      "~/.cursor/mcp.json"                   "mcpServers_object"
detect_agent "Windsurf"    "~/.codeium/windsurf/mcp_config.json"  "mcpServers_object"
detect_agent "Zed"         "~/.config/zed/settings.json"          "zed_context_servers"
detect_agent "Continue"    "~/.continue/config.json"              "mcpServers_array"

# ── stage 4: strip agent configs ──────────────────────────────────────────────
if [[ ${#DETECTED_AGENTS[@]} -gt 0 ]]; then
  section "Stripping agent configs"

  strip_mcpservers_object() {
    python3 - "$1" <<'PYEOF'
import json, sys
path = sys.argv[1]
try:
    with open(path) as f:
        cfg = json.load(f)
except (json.JSONDecodeError, ValueError):
    sys.exit(0)
cfg.get("mcpServers", {}).pop("mcp-cypher-kit", None)
with open(path, "w") as f:
    json.dump(cfg, f, indent=2)
    f.write("\n")
PYEOF
  }

  strip_zed_context_servers() {
    python3 - "$1" <<'PYEOF'
import json, sys
path = sys.argv[1]
try:
    with open(path) as f:
        cfg = json.load(f)
except (json.JSONDecodeError, ValueError):
    sys.exit(0)
cfg.get("context_servers", {}).pop("mcp-cypher-kit", None)
with open(path, "w") as f:
    json.dump(cfg, f, indent=2)
    f.write("\n")
PYEOF
  }

  strip_mcpservers_array() {
    python3 - "$1" <<'PYEOF'
import json, sys
path = sys.argv[1]
try:
    with open(path) as f:
        cfg = json.load(f)
except (json.JSONDecodeError, ValueError):
    sys.exit(0)
cfg["mcpServers"] = [s for s in cfg.get("mcpServers", []) if s.get("name") != "mcp-cypher-kit"]
with open(path, "w") as f:
    json.dump(cfg, f, indent=2)
    f.write("\n")
PYEOF
  }

  for entry in "${DETECTED_AGENTS[@]}"; do
    IFS='|' read -r name config schema <<< "$entry"
    log "Backing up and stripping ${name}..."
    run cp "$config" "${config}.${TIMESTAMP}.bak"
    case "$schema" in
      mcpServers_object)   run strip_mcpservers_object "$config" ;;
      zed_context_servers) run strip_zed_context_servers "$config" ;;
      mcpServers_array)    run strip_mcpservers_array "$config" ;;
    esac
    ok "Stripped ${name}  (backup: ${config}.${TIMESTAMP}.bak)"
  done
fi

# ── stage 5: remove binary ─────────────────────────────────────────────────────
section "Removing binary"

run rm -f "$BIN_PATH"
ok "Removed ${BIN_PATH}"

# ── stage 6: remove config directory ──────────────────────────────────────────
section "Key registry"

if [[ -d "$CONFIG_DIR" ]]; then
  log "Found config directory: ${CONFIG_DIR}"
  if $DRY_RUN; then
    warn "[dry-run] would prompt to delete ${CONFIG_DIR}"
  else
    printf '\n'
    printf '  %s contains your key registry.\n' "$CONFIG_DIR"
    printf '  Deleting it removes all registered key names (not the keys themselves).\n\n'
    read -r -p "  Delete it? [y/N]: " DEL_CONFIG
    printf '\n'
    if [[ "${DEL_CONFIG,,}" == "y" ]]; then
      rm -rf "$CONFIG_DIR"
      ok "Deleted ${CONFIG_DIR}"
    else
      log "Kept ${CONFIG_DIR}"
    fi
  fi
else
  log "Config directory not found -- nothing to remove"
fi

# ── stage 7: summary ───────────────────────────────────────────────────────────
section "Summary"

printf '  %-16s %s\n' "Binary removed:" "$BIN_PATH"
printf '  %-16s %d patched\n' "Agent configs:" "${#DETECTED_AGENTS[@]}"
if [[ ${#DETECTED_AGENTS[@]} -gt 0 ]]; then
  echo
  warn "Restart any affected agents to apply the change"
fi
echo

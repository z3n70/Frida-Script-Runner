#!/usr/bin/env bash
# Install FSR's MCP helper tools on Linux/macOS:
#   - Android MCP (CursorTouch/Android-MCP)        -> uv tool "android-mcp"
#   - REA CLI + MCP (morluto/rea)                  -> npm i -g rea-agents (needs Node 22.23.4+/24.22.1+)
#   - Chrome DevTools MCP (ChromeDevTools/...)     -> npm i -g chrome-devtools-mcp
#   - Craft Anything CLI + MCP (storytold/...)     -> tools/craft-anything/bin/craft-anything-cli
#   - Lightpanda browser + MCP (lightpanda-io/...) -> tools/lightpanda/lightpanda
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT"

NODE_VERSION="${NODE_VERSION:-24.22.1}"
CRAFT_VERSION="${CRAFT_VERSION:-0.7.0}"
LIGHTPANDA_VERSION="${LIGHTPANDA_VERSION:-1.0.10}"

OS="$(uname -s)"
ARCH="$(uname -m)"
case "$OS" in
  Linux) EXPECT_MAGIC="ELF" ;;
  Darwin) EXPECT_MAGIC="Mach-O" ;;
  *) echo "Unsupported OS: $OS (Linux/macOS only)"; exit 1 ;;
esac

log() { printf '\n=== %s ===\n' "$*"; }

# True when $1 is executable and, if `file` is available, its binary format
# matches the current platform (catches a stale Linux binary left on macOS).
bin_ok() {
  local path="$1"
  [ -f "$path" ] && [ -x "$path" ] || return 1
  if command -v file >/dev/null 2>&1; then
    file -b "$path" | grep -q "$EXPECT_MAGIC" || return 1
  fi
  return 0
}

find_chrome_bin() {
  local p
  while IFS= read -r p; do
    [ -n "$p" ] || continue
    if [ -x "$p" ] && { ! command -v file >/dev/null 2>&1 || file -b "$p" | grep -q "$EXPECT_MAGIC"; }; then
      printf '%s\n' "$p"
      return 0
    fi
  done < <(find tools/chrome -maxdepth 8 -type f \( -name chrome -o -name "Google Chrome for Testing" \) 2>/dev/null)
  return 0
}

# ---------------------------------------------------------------- uv + Android MCP
log "uv + Android MCP"
if ! command -v uv >/dev/null 2>&1 && [ ! -x "$HOME/.local/bin/uv" ]; then
  curl -LsSf https://astral.sh/uv/install.sh | sh
fi
export PATH="$HOME/.local/bin:$PATH"
uv tool install --python 3.13 android-mcp || uv tool upgrade android-mcp
ANDROID_MCP_BIN="$(command -v android-mcp || echo "$HOME/.local/bin/android-mcp")"
"$ANDROID_MCP_BIN" --help >/dev/null
echo "android-mcp: $ANDROID_MCP_BIN"

# ---------------------------------------------------------------- Node 24 + REA + Chrome DevTools MCP
log "Node $NODE_VERSION + rea-agents + chrome-devtools-mcp"
if [ -s "$HOME/.nvm/nvm.sh" ]; then
  # shellcheck disable=SC1090
  . "$HOME/.nvm/nvm.sh"
  nvm install "$NODE_VERSION"
  nvm use "$NODE_VERSION"
  nvm alias default "$NODE_VERSION" >/dev/null || true
fi
node -v
npm install -g rea-agents@latest chrome-devtools-mcp@latest
echo "rea: $(command -v rea || true)"
echo "chrome-devtools-mcp: $(command -v chrome-devtools-mcp || true)"

# ---------------------------------------------------------------- Craft Anything
log "Craft Anything $CRAFT_VERSION ($OS/$ARCH)"
CRAFT_BIN="tools/craft-anything/bin/craft-anything-cli"
if ! bin_ok "$CRAFT_BIN"; then
  tmp="$(mktemp -d)"
  if [ "$OS" = "Darwin" ]; then
    # macOS ships the signed/notarized CLI zip (universal).
    curl -fL "https://github.com/storytold/craft-anything/releases/download/v${CRAFT_VERSION}/craft-anything-cli-${CRAFT_VERSION}-macos-universal.zip" \
      -o "$tmp/craft-anything.zip"
    unzip -q "$tmp/craft-anything.zip" -d "$tmp"
    rm -rf tools/craft-anything
    mkdir -p tools/craft-anything/bin
    cp "$tmp/craft-anything-cli-${CRAFT_VERSION}-macos-universal/craft-anything-cli" "$CRAFT_BIN"
  else
    case "$ARCH" in
      x86_64|amd64) craft_asset="linux-x86_64" ;;
      aarch64|arm64) craft_asset="linux-aarch64" ;;
      *) echo "Unsupported craft-anything arch: $ARCH"; exit 1 ;;
    esac
    curl -fL "https://github.com/storytold/craft-anything/releases/download/v${CRAFT_VERSION}/craft-anything-${CRAFT_VERSION}-${craft_asset}.tar.gz" \
      -o "$tmp/craft-anything.tar.gz"
    rm -rf tools/craft-anything
    mkdir -p tools/craft-anything
    tar -xzf "$tmp/craft-anything.tar.gz" -C tools/craft-anything --strip-components=1
  fi
  rm -rf "$tmp"
fi
chmod +x "$CRAFT_BIN"
if [ "$OS" = "Darwin" ] && command -v xattr >/dev/null 2>&1; then
  xattr -dr com.apple.quarantine tools/craft-anything 2>/dev/null || true
fi
"$CRAFT_BIN" --version

# ---------------------------------------------------------------- Lightpanda
log "Lightpanda $LIGHTPANDA_VERSION ($OS/$ARCH)"
LP_BIN="tools/lightpanda/lightpanda"
if ! bin_ok "$LP_BIN"; then
  case "${OS}:${ARCH}" in
    Linux:x86_64|Linux:amd64) lp_asset="lightpanda-x86_64-linux" ;;
    Linux:aarch64|Linux:arm64) lp_asset="lightpanda-aarch64-linux" ;;
    Darwin:arm64|Darwin:aarch64) lp_asset="lightpanda-aarch64-macos" ;;
    Darwin:x86_64) lp_asset="lightpanda-x86_64-macos" ;;
    *) echo "Unsupported Lightpanda platform: $OS/$ARCH"; exit 1 ;;
  esac
  mkdir -p tools/lightpanda
  curl -fL "https://github.com/lightpanda-io/browser/releases/download/${LIGHTPANDA_VERSION}/${lp_asset}" \
    -o "$LP_BIN.tmp"
  mv -f "$LP_BIN.tmp" "$LP_BIN"
  if [ "$OS" = "Darwin" ] && command -v xattr >/dev/null 2>&1; then
    xattr -d com.apple.quarantine "$LP_BIN" 2>/dev/null || true
  fi
fi
chmod +x "$LP_BIN"
"$LP_BIN" version

# ---------------------------------------------------------------- Chrome for Chrome DevTools MCP
log "Chrome for Testing (for Chrome DevTools MCP)"
CHROME_BIN="$(find_chrome_bin)"
if [ -z "$CHROME_BIN" ]; then
  mkdir -p tools/chrome
  if [ -s "$HOME/.nvm/nvm.sh" ]; then
    ( . "$HOME/.nvm/nvm.sh" && nvm use "$NODE_VERSION" >/dev/null && npx -y @puppeteer/browsers install "chrome@${CHROME_CHANNEL:-stable}" --path "$ROOT/tools/chrome" )
  else
    npx -y @puppeteer/browsers install "chrome@${CHROME_CHANNEL:-stable}" --path "$ROOT/tools/chrome"
  fi
  CHROME_BIN="$(find_chrome_bin)"
fi
echo "chrome: ${CHROME_BIN:-not found (install Google Chrome or re-run with network)}"

log "Done"
cat <<EOF
MCP helper binaries are installed for $OS/$ARCH. Start FSR and open:
  - /mcp        -> MCP Servers (rea, ghidra, android-mcp, chrome-devtools, craft-anything, lightpanda)
  - /rasp       -> RASP Bypass (Auto full / auto SSL Pinning + MCP enrichment)
  - /re-tools   -> RE Toolkit (REA CLI)
If FSR is already running, restart it so fsr/mcp_manager.py reseeds config/mcp_servers.json.
EOF

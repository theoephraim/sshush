#!/bin/bash
# Builds the Rust core and the Swift app, assembles build/SSHush.app and signs
# it (ad-hoc by default; no Apple Developer account needed).
#
#   scripts/build-app.sh [--debug] [--install]
#
#   --debug     Debug build of the Swift app (the Rust core is always release).
#   --install   Also copy the app to /Applications and (re)start it.
#
# Environment:
#   SSHUSH_SIGN_IDENTITY  codesign identity to use instead of ad-hoc ("-"),
#                         e.g. a self-signed certificate from Keychain Access.
#                         A stable identity keeps macOS permission grants
#                         across rebuilds; ad-hoc builds look new every time.
set -euo pipefail
cd "$(dirname "$0")/.."
ROOT=$PWD
export PATH="/opt/homebrew/opt/rustup/bin:$HOME/.cargo/bin:$PATH"

config=release
install=false
for arg in "$@"; do
  case "$arg" in
    --debug) config=debug ;;
    --install) install=true ;;
    -h|--help) sed -n '2,16p' "$0" | sed 's/^# \{0,1\}//'; exit 0 ;;
    *) echo "Unknown option: $arg (try --help)" >&2; exit 1 ;;
  esac
done
identity="${SSHUSH_SIGN_IDENTITY:--}"

# --- Preflight: fail early with a useful message ---------------------------
fail() { echo "error: $*" >&2; exit 1; }

[[ "$(uname -s)" == Darwin ]] || fail "SSHush is a macOS app."
[[ "$(uname -m)" == arm64 ]] || fail "SSHush needs an Apple silicon Mac."
macos=$(sw_vers -productVersion)
macos_major=${macos%%.*}
[[ "$macos_major" =~ ^[0-9]+$ ]] && (( macos_major >= 26 )) || fail "SSHush needs macOS 26 or later (this Mac has $macos). It uses Secure Enclave ML-KEM, new in macOS 26."
command -v swift >/dev/null || fail "Swift not found. Install Xcode 26+ or the Command Line Tools: xcode-select --install"
sdk=$(xcrun --show-sdk-version 2>/dev/null || echo 0)
sdk_major=${sdk%%.*}
[[ "$sdk_major" =~ ^[0-9]+$ ]] && (( sdk_major >= 26 )) || fail "The macOS SDK is $sdk; SSHush needs the macOS 26 SDK. Update Xcode or the Command Line Tools (softwareupdate --list)."
command -v cargo >/dev/null || fail "Rust not found. Install it from https://rustup.rs (or: brew install rustup && rustup-init)."

echo "==> Rust core and CLI"
(cd core && cargo build --locked --release --lib --bin sshush -q)

echo "==> Swift app ($config)"
log=$(mktemp)
trap 'rm -f "${log:-}"' EXIT
if ! (cd app && swift build -c "$config" >"$log" 2>&1); then
  esc=$(printf '\033')
  if grep -qE "error:" "$log"; then
    grep -E "error:" "$log" | sed "s/${esc}\[[0-9;]*m//g" | sort -u >&2
  else
    sed "s/${esc}\[[0-9;]*m//g" "$log" >&2
  fi
  echo "Swift build failed" >&2
  exit 1
fi
rm -f "$log"
log=""
bin="app/.build/$config/SSHush"

echo "==> Bundle"
APP="$ROOT/build/SSHush.app"
rm -rf "$APP"
mkdir -p "$APP/Contents/MacOS" "$APP/Contents/Resources" "$APP/Contents/Helpers"
cp app/Resources/Info.plist "$APP/Contents/Info.plist"
cp app/Resources/AppIcon.icns "$APP/Contents/Resources/AppIcon.icns"
cp "$bin" "$APP/Contents/MacOS/SSHush"
# The `sshush` command line (the app links ~/.sshush/bin/sshush to it).
cp core/target/release/sshush "$APP/Contents/Helpers/sshush"

if [[ "$identity" == "-" ]]; then
  echo "==> Sign (ad-hoc)"
  codesign --force --options runtime --timestamp=none --sign - "$APP/Contents/Helpers/sshush"
  codesign --force --options runtime --timestamp=none --sign - "$APP"
else
  echo "==> Sign ($identity)"
  codesign --force --options runtime --timestamp=none --sign "$identity" "$APP/Contents/Helpers/sshush"
  codesign --force --options runtime --timestamp=none --sign "$identity" "$APP"
fi
codesign --verify --strict "$APP"
echo "Built $APP"

if $install; then
  DEST=/Applications/SSHush.app
  STAGE=/Applications/.SSHush.app.new
  ME=$(id -u)
  echo "==> Install to $DEST"
  if pgrep -u "$ME" -xq SSHush; then
    osascript -e 'tell application id "dev.sshush.SSHush" to quit' >/dev/null 2>&1 || true
    for _ in {1..20}; do pgrep -u "$ME" -xq SSHush || break; sleep 0.25; done
    pgrep -u "$ME" -xq SSHush && fail "SSHush is still running; quit it from the menu bar and try again."
  fi
  rm -rf "$STAGE"
  ditto "$APP" "$STAGE"
  rm -rf "$DEST"
  mv "$STAGE" "$DEST"
  open "$DEST"
  echo "Installed and started $DEST"
fi

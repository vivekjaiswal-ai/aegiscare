#!/usr/bin/env bash
# Build the AegisCare macOS application bundle.
#
# Default: universal (arm64 + x86_64) release build, universal .app, zip.
# Signing and notarization are optional placeholders; no secrets are required.
#
#   scripts/build-macos.sh
#   scripts/build-macos.sh --version 1.0.0 --dmg
#   AEGIS_SIGN_IDENTITY="Developer ID Application: Example (TEAMID)" \
#     AEGIS_NOTARY_PROFILE=aegis-notary scripts/build-macos.sh
#
# The script never installs toolchains. Missing Rust targets print the exact
# `rustup target add` command and exit.
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
OUT="$ROOT/dist"
VERSION=""
ARCH_MODE="universal"
SKIP_BUILD=0
SKIP_TESTS=0
NO_ZIP=0
MAKE_DMG=0
NO_STAGE=0

BUNDLE_ID="io.github.aegiscare"
APP_NAME="AegisCare"

log() { printf '%s\n' "$*"; }
warn() { printf 'WARNING: %s\n' "$*" >&2; }
die() { printf 'ERROR: %s\n' "$*" >&2; exit 1; }

usage() {
  cat <<'EOF'
Usage: scripts/build-macos.sh [options]

Options:
  --version VERSION   Package version (default: workspace version)
  --out DIR           Output directory (default: dist/)
  --arch MODE         universal (default), arm64, or x64 (host cross-build)
  --skip-build        Reuse existing target/<triple>/release binaries
  --skip-tests        Do not run cargo test
  --no-zip            Do not create the application zip
  --dmg               Also create a DMG (requires hdiutil)
  --no-stage          Reuse resources/manifest.json without running xtask
  -h, --help          Show this help

Environment:
  AEGIS_SIGN_IDENTITY   Developer ID Application identity for codesign.
  AEGIS_NOTARY_PROFILE  notarytool keychain profile for notarization.

Codesign and notarization are skipped when the variables are unset.
EOF
}

while (($#)); do
  case "$1" in
    --version)
      [[ $# -ge 2 ]] || die "--version requires a value"
      VERSION="$2"; shift 2 ;;
    --version=*) VERSION="${1#*=}"; shift ;;
    --out)
      [[ $# -ge 2 ]] || die "--out requires a directory"
      OUT="$2"; shift 2 ;;
    --out=*) OUT="${1#*=}"; shift ;;
    --arch)
      [[ $# -ge 2 ]] || die "--arch requires a value"
      ARCH_MODE="$2"; shift 2 ;;
    --arch=*) ARCH_MODE="${1#*=}"; shift ;;
    --skip-build) SKIP_BUILD=1; shift ;;
    --skip-tests) SKIP_TESTS=1; shift ;;
    --no-zip) NO_ZIP=1; shift ;;
    --dmg) MAKE_DMG=1; shift ;;
    --no-stage) NO_STAGE=1; shift ;;
    -h|--help) usage; exit 0 ;;
    *) die "unknown option: $1 (try --help)" ;;
  esac
done

[[ "$(uname -s)" == "Darwin" ]] || die "macOS bundles must be built on macOS (lipo, codesign, iconutil)."
command -v cargo >/dev/null 2>&1 || die "cargo was not found; install Rust with rustup."
command -v rustup >/dev/null 2>&1 || die "rustup was not found; install Rust with rustup."
command -v lipo >/dev/null 2>&1 || die "lipo was not found; install Xcode Command Line Tools."

if [[ -z "$VERSION" ]]; then
  VERSION="$(sed -n 's/^version = "\([^"]*\)"/\1/p' "$ROOT/Cargo.toml" | head -n 1)"
fi
[[ -n "$VERSION" ]] || die "could not determine the workspace version; pass --version"
VERSION="${VERSION#v}"
[[ "$VERSION" =~ ^[0-9]+\.[0-9]+\.[0-9]+(\.[0-9]+)?$ ]] \
  || die "version must be numeric x.y.z or x.y.z.w (got: $VERSION)"

case "$ARCH_MODE" in
  universal) TARGETS=(aarch64-apple-darwin x86_64-apple-darwin); ARCH_LABEL="universal" ;;
  arm64)     TARGETS=(aarch64-apple-darwin); ARCH_LABEL="arm64" ;;
  x64)       TARGETS=(x86_64-apple-darwin); ARCH_LABEL="x64" ;;
  *) die "--arch must be universal, arm64 or x64" ;;
esac

for target in "${TARGETS[@]}"; do
  if ! rustup target list --installed 2>/dev/null | grep -qx "$target"; then
    printf 'ERROR: Rust target %s is not installed.\nRun exactly:\n  rustup target add %s\n' \
      "$target" "$target" >&2
    exit 2
  fi
done

log "AegisCare macOS package"
log "  root:    $ROOT"
log "  version: $VERSION"
log "  arch:    $ARCH_LABEL (${TARGETS[*]})"

if ((SKIP_TESTS == 0)); then
  log "Running workspace tests..."
  (cd "$ROOT" && cargo test --workspace --locked)
fi

if ((SKIP_BUILD == 0)); then
  export MACOSX_DEPLOYMENT_TARGET="${MACOSX_DEPLOYMENT_TARGET:-11.0}"
  for target in "${TARGETS[@]}"; do
    log "Building $target..."
    (cd "$ROOT" && cargo build --release --locked --workspace --target "$target")
  done
fi

TARGET_DIR="$(
  cd "$ROOT" && python3 -c 'import json,subprocess; print(json.loads(subprocess.check_output(["cargo","metadata","--no-deps","--format-version","1"]))["target_directory"])'
)"

mkdir -p "$OUT"
PKG_NAME="aegis-care-${VERSION}-macos-${ARCH_LABEL}"
PKG="$OUT/$PKG_NAME"
APP="$PKG/$APP_NAME.app"
rm -rf -- "$PKG"
mkdir -p "$APP/Contents/MacOS" "$APP/Contents/Resources"

merge_binary() {
  local dest_name="$1"; shift
  local source_name="" candidate
  for candidate in "$@"; do
    local probe="$TARGET_DIR/${TARGETS[0]}/release/$candidate"
    if [[ -f "$probe" ]]; then
      source_name="$candidate"
      break
    fi
  done
  [[ -n "$source_name" ]] || die "expected binary not found in target directories (tried: $*)"
  local inputs=()
  for target in "${TARGETS[@]}"; do
    local path="$TARGET_DIR/$target/release/$source_name"
    [[ -f "$path" ]] || die "expected binary not found: $path"
    inputs+=("$path")
  done
  lipo -create -output "$APP/Contents/MacOS/$dest_name" "${inputs[@]}"
  chmod 0755 "$APP/Contents/MacOS/$dest_name"
  log "  $dest_name <- $source_name (${ARCH_LABEL})"
}

merge_binary "aegis-gui" "aegis-gui" "asc-gui"
merge_binary "aegis" "aegis" "asc"
merge_binary "AegisService" "AegisService" "ASCService"
merge_binary "AegisTray" "AegisTray" "ASCTray"

sed \
  -e "s|@VERSION@|$VERSION|g" \
  -e "s|@BUILD@|$(printf '%s' "$VERSION" | cut -d. -f1-3)|g" \
  -e "s|@BUNDLE_ID@|$BUNDLE_ID|g" \
  "$ROOT/packaging/macos/Info.plist.in" > "$APP/Contents/Info.plist"
printf 'APPL????' > "$APP/Contents/PkgInfo"

make_icns() {
  local source="$1" output="$2"
  local iconset
  iconset="$(mktemp -d)/AegisCare.iconset"
  mkdir -p "$iconset"
  local spec size name
  for spec in \
    "16 icon_16x16.png" "32 icon_16x16@2x.png" \
    "32 icon_32x32.png" "64 icon_32x32@2x.png" \
    "128 icon_128x128.png" "256 icon_128x128@2x.png" \
    "256 icon_256x256.png" "512 icon_256x256@2x.png" \
    "512 icon_512x512.png" "1024 icon_512x512@2x.png"; do
    size="${spec%% *}"; name="${spec#* }"
    sips -z "$size" "$size" "$source" --out "$iconset/$name" >/dev/null
  done
  iconutil -c icns "$iconset" -o "$output"
  rm -rf -- "$(dirname "$iconset")"
}

if [[ -f "$ROOT/resources/branding/aegis.icns" ]]; then
  cp -p "$ROOT/resources/branding/aegis.icns" "$APP/Contents/Resources/aegis.icns"
elif [[ -f "$ROOT/resources/branding/aegis-1024.png" || -f "$ROOT/resources/branding/aegis-512.png" ]] \
  && command -v iconutil >/dev/null 2>&1; then
  ICON_MASTER="$ROOT/resources/branding/aegis-1024.png"
  [[ -f "$ICON_MASTER" ]] || ICON_MASTER="$ROOT/resources/branding/aegis-512.png"
  log "Generating aegis.icns from ${ICON_MASTER#"$ROOT"/}"
  make_icns "$ICON_MASTER" "$APP/Contents/Resources/aegis.icns"
else
  warn "no aegis.icns or high-resolution aegis PNG found; the bundle will use the generic app icon"
fi

log "Staging resources..."
if ((NO_STAGE == 0)); then
  (cd "$ROOT" && cargo run -q -p xtask -- stage-resources)
else
  [[ -f "$ROOT/resources/manifest.json" ]] || die "--no-stage requires resources/manifest.json"
fi
python3 - "$ROOT/resources" "$APP/Contents/Resources" <<'PY'
import hashlib
import json
import os
import shutil
import sys

root, destination = sys.argv[1], sys.argv[2]
with open(os.path.join(root, "manifest.json"), "r", encoding="utf-8") as handle:
    manifest = json.load(handle)
if not manifest.get("files"):
    raise SystemExit("resources/manifest.json contains no files")

lines = [
    "# AegisCare original resource manifest",
    "# Generated by scripts/build-macos.sh from resources/manifest.json",
    "# Verify with: shasum -a 256 -c RESOURCE-MANIFEST.sha256",
]
for entry in manifest["files"]:
    relative = entry["path"]
    source_label = str(entry.get("source", "")).replace("\\", "/")
    parts = relative.split("/")
    if (
        not relative
        or os.path.isabs(relative)
        or ".." in parts
        or parts[0] == "local"
        or "\\" in relative
        or source_label.startswith("reference/")
        or "/reference/" in source_label
    ):
        raise SystemExit(f"unsafe resource path in manifest: {relative!r}")
    source = os.path.join(root, *parts)
    if not os.path.isfile(source):
        raise SystemExit(f"missing staged resource: {source}")
    if os.path.getsize(source) != entry["bytes"]:
        raise SystemExit(f"size mismatch for {relative}")
    digest = hashlib.sha256()
    with open(source, "rb") as handle:
        for chunk in iter(lambda: handle.read(1024 * 1024), b""):
            digest.update(chunk)
    actual = digest.hexdigest()
    if actual != entry["sha256"]:
        raise SystemExit(f"sha256 mismatch for {relative}")
    target = os.path.join(destination, *parts)
    os.makedirs(os.path.dirname(target), exist_ok=True)
    shutil.copy2(source, target)
    lines.append(f"{actual}  {relative}")

shutil.copy2(os.path.join(root, "manifest.json"),
             os.path.join(destination, "RESOURCE-MANIFEST.json"))
with open(os.path.join(destination, "RESOURCE-MANIFEST.sha256"), "w", encoding="utf-8") as handle:
    handle.write("\n".join(lines) + "\n")
print(f"  copied {len(manifest['files'])} resource file(s)")
PY

if [[ -d "$ROOT/resources/branding" ]]; then
  mkdir -p "$APP/Contents/Resources/branding"
  cp -p "$ROOT"/resources/branding/* "$APP/Contents/Resources/branding/" 2>/dev/null || true
fi

# The runtime derives its install root from the executable directory. Mirror the
# read-only resources beside MacOS as well as in the standard Resources folder,
# so bundled rules and language strings resolve without environment variables.
for entry in Language Toolbox_Language Config Update Database rules skin \
  "Surfing Protection" branding RESOURCE-MANIFEST.json RESOURCE-MANIFEST.sha256; do
  if [[ -e "$APP/Contents/Resources/$entry" ]]; then
    cp -R "$APP/Contents/Resources/$entry" "$APP/Contents/MacOS/"
  fi
done

mkdir -p "$APP/Contents/Resources/docs"
for doc in WINDOWS.md BUILD.md RELEASE.md; do
  [[ -f "$ROOT/docs/$doc" ]] && cp -p "$ROOT/docs/$doc" "$APP/Contents/Resources/docs/"
done
for doc in LICENSE NOTICE; do
  [[ -f "$ROOT/$doc" ]] && cp -p "$ROOT/$doc" "$APP/Contents/Resources/docs/"
done
[[ -f "$ROOT/packaging/README.md" ]] && cp -p "$ROOT/packaging/README.md" "$APP/Contents/Resources/docs/PACKAGING.md"
[[ -f "$ROOT/packaging/macos/README.md" ]] && cp -p "$ROOT/packaging/macos/README.md" "$APP/Contents/Resources/docs/MACOS.md"

mkdir -p "$PKG/LaunchAgents"
cp -p "$ROOT/packaging/macos/io.github.aegiscare.tray.plist" \
  "$PKG/LaunchAgents/io.github.aegiscare.tray.plist"

cat > "$PKG/README.txt" <<EOF
AegisCare $VERSION - macOS $ARCH_LABEL
================================================================================

Install:
  1. Drag AegisCare.app to /Applications.
  2. Optional tray at login:
       cp LaunchAgents/io.github.aegiscare.tray.plist ~/Library/LaunchAgents/
       launchctl bootstrap gui/\$(id -u) ~/Library/LaunchAgents/io.github.aegiscare.tray.plist

Command line:
  /Applications/AegisCare.app/Contents/MacOS/aegis scan --json
  AEGIS_INSTALL_DIR=/Applications/AegisCare.app/Contents/Resources \\
    /Applications/AegisCare.app/Contents/MacOS/aegis scan --json

Binaries:
  aegis-gui     desktop application
  aegis         command line
  AegisService  background scheduler and local IPC
  AegisTray     optional menu-bar helper

There is no licence key, activation, trial or account. The application works
fully offline. User data lives in ~/Library/Application Support/AegisCare and
is not removed by replacing the app.

License: MIT. See docs/LICENSE and docs/NOTICE.
EOF

SIGNED=0
NOTARIZED=0
if [[ -n "${AEGIS_SIGN_IDENTITY:-}" ]]; then
  log "Codesigning with: $AEGIS_SIGN_IDENTITY"
  for binary in aegis-gui aegis AegisService AegisTray; do
    codesign --force --timestamp --options runtime --sign "$AEGIS_SIGN_IDENTITY" \
      "$APP/Contents/MacOS/$binary"
  done
  codesign --force --timestamp --options runtime --sign "$AEGIS_SIGN_IDENTITY" "$APP"
  codesign --verify --deep --strict --verbose=2 "$APP"
  SIGNED=1
else
  warn "AEGIS_SIGN_IDENTITY is unset; the bundle is unsigned"
fi

if ((NO_ZIP == 0)); then
  ZIP="$OUT/$PKG_NAME.zip"
  rm -f -- "$ZIP"
  if ((SIGNED)) && [[ -n "${AEGIS_NOTARY_PROFILE:-}" ]]; then
    log "Submitting for notarization with profile: $AEGIS_NOTARY_PROFILE"
    TMP_ZIP="$(mktemp -d)/AegisCare.zip"
    ditto -c -k --keepParent "$APP" "$TMP_ZIP"
    xcrun notarytool submit "$TMP_ZIP" \
      --keychain-profile "$AEGIS_NOTARY_PROFILE" --wait
    xcrun stapler staple "$APP"
    xcrun stapler validate "$APP"
    spctl --assess --type execute --verbose=2 "$APP" || warn "spctl assessment did not pass"
    NOTARIZED=1
  fi
  ditto -c -k --keepParent "$PKG" "$ZIP"
  log "  zip: $ZIP"
fi

if ((MAKE_DMG)); then
  command -v hdiutil >/dev/null 2>&1 || die "hdiutil was not found"
  DMG="$OUT/$PKG_NAME.dmg"
  STAGE="$(mktemp -d)/dmg"
  mkdir -p "$STAGE"
  cp -R "$APP" "$STAGE/"
  ln -s /Applications "$STAGE/Applications"
  rm -f -- "$DMG"
  hdiutil create -volname "AegisCare $VERSION" -srcfolder "$STAGE" -ov -format UDZO "$DMG" >/dev/null
  rm -rf -- "$(dirname "$STAGE")"
  log "  dmg: $DMG"
fi

cat > "$OUT/BUILD-INFO.json" <<EOF
{
  "product": "AegisCare",
  "package": "$PKG_NAME",
  "version": "$VERSION",
  "targets": "${TARGETS[*]}",
  "arch": "$ARCH_LABEL",
  "profile": "release",
  "toolchain": "$(rustc --version)",
  "cargo": "$(cargo --version)",
  "commit": "$(git -C "$ROOT" rev-parse --short=12 HEAD 2>/dev/null || echo unknown)",
  "signed": $([[ $SIGNED -eq 1 ]] && echo true || echo false),
  "notarized": $([[ $NOTARIZED -eq 1 ]] && echo true || echo false),
  "clean_room": true,
  "install": "/Applications/AegisCare.app",
  "user_data": "~/Library/Application Support/AegisCare"
}
EOF

(
  cd "$OUT"
  : > SHA256SUMS
  HASH_CMD=(shasum -a 256)
  if command -v sha256sum >/dev/null 2>&1; then
    HASH_CMD=(sha256sum)
  fi
  while IFS= read -r file; do
    "${HASH_CMD[@]}" "$file" >> SHA256SUMS
  done < <(
    find . -maxdepth 1 -type f \( -name '*.zip' -o -name '*.dmg' -o -name 'BUILD-INFO.json' \) -print \
      | sed 's|^\./||' | LC_ALL=C sort
  )
)

log ""
log "macOS package complete: $PKG"
if ((NO_ZIP == 0)); then
  log "  zip: ${OUT#"$ROOT"/}/$PKG_NAME.zip"
fi
log "Install by dragging AegisCare.app to /Applications."

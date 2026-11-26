#!/usr/bin/env bash
# Build the AegisCare Linux package for the host architecture.
#
# Produces:
#   dist/aegis-care-<ver>-linux-<arch>/          install tree for /opt/aegiscare
#   dist/aegis-care-<ver>-linux-<arch>.tar.gz    archive of that tree
#   dist/AegisCare.AppDir/                       AppImage-style staging tree
#   dist/aegis-care-<ver>-linux-<arch>.AppImage  if appimagetool is installed
#   dist/BUILD-INFO.json, dist/SHA256SUMS
#
# The script never installs packages or toolchains. It prints the exact command
# when an optional AppImage tool is missing.
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
OUT="$ROOT/dist"
VERSION=""
SKIP_BUILD=0
SKIP_TESTS=0
NO_TAR=0
NO_APPIMAGE=0
NO_STAGE=0

log() { printf '%s\n' "$*"; }
warn() { printf 'WARNING: %s\n' "$*" >&2; }
die() { printf 'ERROR: %s\n' "$*" >&2; exit 1; }

usage() {
  cat <<'EOF'
Usage: scripts/build-linux.sh [options]

Options:
  --version VERSION   Package version (default: workspace version)
  --out DIR           Output directory (default: dist/)
  --skip-build        Reuse existing target/release binaries
  --skip-tests        Do not run cargo test
  --no-tar            Do not create the tar.gz archive
  --no-appimage       Do not look for appimagetool; still create the AppDir
  --no-stage          Reuse resources/manifest.json without running xtask
  -h, --help          Show this help

Outputs:
  dist/aegis-care-<ver>-linux-<arch>/          tree for /opt/aegiscare
  dist/aegis-care-<ver>-linux-<arch>.tar.gz
  dist/AegisCare.AppDir/                       AppImage staging tree
  dist/aegis-care-<ver>-linux-<arch>.AppImage   optional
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
    --skip-build) SKIP_BUILD=1; shift ;;
    --skip-tests) SKIP_TESTS=1; shift ;;
    --no-tar) NO_TAR=1; shift ;;
    --no-appimage) NO_APPIMAGE=1; shift ;;
    --no-stage) NO_STAGE=1; shift ;;
    -h|--help) usage; exit 0 ;;
    *) die "unknown option: $1 (try --help)" ;;
  esac
done

[[ "$(uname -s)" == "Linux" ]] || die "this script builds Linux packages on Linux"
command -v cargo >/dev/null 2>&1 || die "cargo was not found; install Rust with rustup."

if [[ -z "$VERSION" ]]; then
  VERSION="$(sed -n 's/^version = "\([^"]*\)"/\1/p' "$ROOT/Cargo.toml" | head -n 1)"
fi
[[ -n "$VERSION" ]] || die "could not determine the workspace version; pass --version"
VERSION="${VERSION#v}"
[[ "$VERSION" =~ ^[0-9]+\.[0-9]+\.[0-9]+(\.[0-9]+)?$ ]] \
  || die "version must be numeric x.y.z or x.y.z.w (got: $VERSION)"

case "$(uname -m)" in
  x86_64|amd64) ARCH="x86_64"; APPIMAGE_ARCH="x86_64" ;;
  aarch64|arm64) ARCH="aarch64"; APPIMAGE_ARCH="aarch64" ;;
  *) die "unsupported Linux architecture: $(uname -m)" ;;
esac

log "AegisCare Linux package"
log "  root:    $ROOT"
log "  version: $VERSION"
log "  arch:    $ARCH"

if ((SKIP_TESTS == 0)); then
  log "Running workspace tests..."
  (cd "$ROOT" && cargo test --workspace --locked)
fi

if ((SKIP_BUILD == 0)); then
  log "Building release binaries..."
  (cd "$ROOT" && cargo build --release --locked --workspace)
fi

TARGET_DIR="$(
  cd "$ROOT" && python3 -c 'import json,subprocess; print(json.loads(subprocess.check_output(["cargo","metadata","--no-deps","--format-version","1"]))["target_directory"])'
)"
RELEASE_DIR="$TARGET_DIR/release"

mkdir -p "$OUT"
PKG_NAME="aegis-care-${VERSION}-linux-${ARCH}"
PKG="$OUT/$PKG_NAME"
rm -rf -- "$PKG"
mkdir -p "$PKG/share/applications" "$PKG/share/icons/hicolor" \
  "$PKG/share/systemd/user" "$PKG/share/metainfo" "$PKG/share/doc/aegiscare"

copy_binary() {
  local dest_name="$1"; shift
  local source_name="" candidate source
  for candidate in "$@"; do
    if [[ -f "$RELEASE_DIR/$candidate" ]]; then
      source_name="$candidate"
      break
    fi
  done
  [[ -n "$source_name" ]] || die "expected binary not found in $RELEASE_DIR (tried: $*)"
  source="$RELEASE_DIR/$source_name"
  install -m 0755 "$source" "$PKG/$dest_name"
  log "  $dest_name <- $source_name"
}

copy_binary "aegis" "aegis" "asc"
copy_binary "aegis-gui" "aegis-gui" "asc-gui"
copy_binary "AegisService" "AegisService" "ASCService"
copy_binary "AegisTray" "AegisTray" "ASCTray"

stage_resources() {
  local destination="$1"
  if ((NO_STAGE == 0)); then
    (cd "$ROOT" && cargo run -q -p xtask -- stage-resources)
  else
    [[ -f "$ROOT/resources/manifest.json" ]] \
      || die "--no-stage requires resources/manifest.json"
  fi
  python3 - "$ROOT/resources" "$destination" <<'PY'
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
    "# Generated by scripts/build-linux.sh from resources/manifest.json",
    "# Verify with: sha256sum -c RESOURCE-MANIFEST.sha256",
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
print(f"  copied {len(manifest['files'])} resource file(s) to {destination}")
PY
}

log "Staging resources..."
stage_resources "$PKG"

install -m 0644 "$ROOT/packaging/linux/aegis-care.desktop" \
  "$PKG/share/applications/aegis-care.desktop"
install -m 0644 "$ROOT/packaging/linux/aegiscare.service" \
  "$PKG/share/systemd/user/aegiscare.service"
install -m 0644 "$ROOT/packaging/linux/io.github.aegiscare.appdata.xml" \
  "$PKG/share/metainfo/io.github.aegiscare.appdata.xml"
install -m 0755 "$ROOT/scripts/install-linux.sh" "$PKG/install.sh"

ICON_SIZES=(16 24 32 48 64 128 256 512 1024)
FOUND_ICON=0
for size in "${ICON_SIZES[@]}"; do
  source="$ROOT/resources/branding/aegis-${size}.png"
  if [[ -f "$source" ]]; then
    install -Dm644 "$source" "$PKG/share/icons/hicolor/${size}x${size}/apps/aegis.png"
    FOUND_ICON=1
  fi
done
if ((FOUND_ICON == 0)); then
  warn "resources/branding/aegis-*.png not found; the .desktop icon 'aegis' will be missing"
fi
if [[ -f "$ROOT/resources/branding/aegis-256.png" ]]; then
  install -Dm644 "$ROOT/resources/branding/aegis-256.png" "$PKG/share/pixmaps/aegis.png"
fi

mkdir -p "$PKG/share/doc/aegiscare"
for doc in docs/WINDOWS.md docs/BUILD.md docs/RELEASE.md LICENSE NOTICE packaging/README.md packaging/linux/README.md; do
  [[ -f "$ROOT/$doc" ]] || continue
  name="$(basename "$doc")"
  [[ "$name" == "README.md" ]] && name="$(basename "$(dirname "$doc")")-README.md"
  install -m 0644 "$ROOT/$doc" "$PKG/share/doc/aegiscare/$name"
done

cat > "$PKG/README.txt" <<EOF
# AegisCare $VERSION for Linux ($ARCH)

Offline system care: clean, optimize and protect. There is no licence key,
activation, trial, account or telemetry.

Install to \`/opt/aegiscare\` and expose the CLI in \`~/.local/bin\`:

\`\`\`sh
sudo ./install.sh --staged .
\`\`\`

Or copy this directory manually:

\`\`\`sh
sudo install -d /opt/aegiscare
sudo cp -a . /opt/aegiscare/
sudo ln -sf /opt/aegiscare/aegis /usr/local/bin/aegis
mkdir -p ~/.local/bin && ln -sf /opt/aegiscare/aegis ~/.local/bin/aegis
\`\`\`

Binaries: \`aegis-gui\`, \`aegis\`, \`AegisService\`, \`AegisTray\`.
The tray is optional; the GUI and CLI work without it.

User data lives in \`~/.config/aegiscare\` and is not removed on upgrade.

systemd user service:

\`\`\`sh
mkdir -p ~/.config/systemd/user
cp share/systemd/user/aegiscare.service ~/.config/systemd/user/
systemctl --user daemon-reload
systemctl --user enable --now aegiscare.service
\`\`\`
EOF

# ---------------------------------------------------------------------------
# AppImage-style AppDir (portable; does not require AppImage tooling)
# ---------------------------------------------------------------------------
APPDIR="$OUT/AegisCare.AppDir"
rm -rf -- "$APPDIR"
mkdir -p "$APPDIR/usr/bin" "$APPDIR/usr/lib/aegiscare" \
  "$APPDIR/usr/share/applications" "$APPDIR/usr/share/icons/hicolor" \
  "$APPDIR/usr/share/metainfo" "$APPDIR/usr/share/doc/aegiscare"

for binary in aegis aegis-gui AegisService AegisTray; do
  install -m 0755 "$PKG/$binary" "$APPDIR/usr/bin/$binary"
done
install -m 0755 "$ROOT/packaging/linux/AppRun" "$APPDIR/AppRun"
stage_resources "$APPDIR/usr/lib/aegiscare"
cp -a "$PKG/share/icons/hicolor/." "$APPDIR/usr/share/icons/hicolor/" 2>/dev/null || true
install -m 0644 "$ROOT/packaging/linux/aegis-care.desktop" "$APPDIR/aegis-care.desktop"
install -m 0644 "$ROOT/packaging/linux/aegis-care.desktop" "$APPDIR/usr/share/applications/aegis-care.desktop"
install -m 0644 "$ROOT/packaging/linux/io.github.aegiscare.appdata.xml" "$APPDIR/usr/share/metainfo/io.github.aegiscare.appdata.xml"
cp -a "$PKG/share/doc/aegiscare/." "$APPDIR/usr/share/doc/aegiscare/"
if [[ -f "$ROOT/resources/branding/aegis-256.png" ]]; then
  install -m 0644 "$ROOT/resources/branding/aegis-256.png" "$APPDIR/aegis.png"
  install -m 0644 "$ROOT/resources/branding/aegis-256.png" "$APPDIR/.DirIcon"
fi

APPIMAGE=""
if ((NO_APPIMAGE == 0)); then
  TOOL="${APPIMAGETOOL:-}"
  if [[ -z "$TOOL" ]] && command -v appimagetool >/dev/null 2>&1; then
    TOOL="$(command -v appimagetool)"
  fi
  if [[ -n "$TOOL" ]]; then
    log "Building AppImage with $TOOL"
    APPIMAGE="$OUT/aegis-care-${VERSION}-linux-${ARCH}.AppImage"
    rm -f -- "$APPIMAGE"
    ARCH="$APPIMAGE_ARCH" APPIMAGE_EXTRACT_AND_RUN="${APPIMAGE_EXTRACT_AND_RUN:-1}" \
      "$TOOL" "$APPDIR" "$APPIMAGE"
    log "  AppImage: $APPIMAGE"
  else
    warn "appimagetool not found; AppDir staged at $APPDIR (no AppImage produced)"
  fi
fi

TARBALL=""
if ((NO_TAR == 0)); then
  TARBALL="$OUT/$PKG_NAME.tar.gz"
  rm -f -- "$TARBALL"
  tar -C "$OUT" -czf "$TARBALL" "$PKG_NAME"
  log "  tarball: $TARBALL"
fi

cat > "$OUT/BUILD-INFO.json" <<EOF
{
  "product": "AegisCare",
  "package": "$PKG_NAME",
  "version": "$VERSION",
  "target": "$ARCH-unknown-linux-gnu",
  "profile": "release",
  "toolchain": "$(rustc --version)",
  "cargo": "$(cargo --version)",
  "commit": "$(git -C "$ROOT" rev-parse --short=12 HEAD 2>/dev/null || echo unknown)",
  "signed": false,
  "clean_room": true,
  "install": "/opt/aegiscare",
  "cli_link": "~/.local/bin/aegis",
  "user_data": "~/.config/aegiscare"
}
EOF

(
  cd "$OUT"
  : > SHA256SUMS
  find . -maxdepth 1 -type f \( -name '*.tar.gz' -o -name '*.AppImage' -o -name 'BUILD-INFO.json' \) \
    -printf '%f\n' | LC_ALL=C sort | xargs -r sha256sum >> SHA256SUMS
)

log ""
log "Linux package complete: $PKG"
log "Install with: scripts/install-linux.sh --staged \"$PKG\""

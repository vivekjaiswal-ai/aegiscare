#!/usr/bin/env bash
# Best-effort Linux cross-build of AegisCare for Windows x86_64 with MinGW-w64.
#
# This is a smoke-test artifact, not the release build. It does not run Windows
# tests, does not produce an installer and cannot Authenticode-sign. Release
# Windows artifacts come from packaging/windows/build.ps1 on Windows/MSVC.
#
#   scripts/build-windows-gnu.sh
#   scripts/build-windows-gnu.sh --version 1.0.0 --check
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
TARGET="x86_64-pc-windows-gnu"
VERSION=""
OUT="$ROOT/dist"
CHECK_ONLY=0
ALLOW_MISSING_BINS=0

log() { printf '%s\n' "$*"; }
warn() { printf 'WARNING: %s\n' "$*" >&2; }
die() { printf 'ERROR: %s\n' "$*" >&2; exit 1; }

usage() {
  cat <<'EOF'
Usage: scripts/build-windows-gnu.sh [options]

Options:
  --version VERSION       Package version (default: workspace version)
  --out DIR               Output directory (default: dist/)
  --check                 Check prerequisites only
  --allow-missing-bins    Package available executables (development only)
  -h, --help              Show this help

Prerequisites (this script does not install them):
  rustup target add x86_64-pc-windows-gnu
  Debian/Ubuntu: sudo apt-get install gcc-mingw-w64-x86-64
  Fedora:        sudo dnf install mingw64-gcc
  Arch:          sudo pacman -S mingw-w64-gcc

Limitations:
  * MinGW output is not the release target; ship the MSVC build.
  * Windows tests cannot run on Linux. CI tests the MSVC build on Windows.
  * No code signing, Inno Setup, WiX or MSI.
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
    --check) CHECK_ONLY=1; shift ;;
    --allow-missing-bins) ALLOW_MISSING_BINS=1; shift ;;
    -h|--help) usage; exit 0 ;;
    *) die "unknown option: $1 (try --help)" ;;
  esac
done

VERSION="${VERSION#v}"
command -v cargo >/dev/null 2>&1 || die "cargo was not found. Install Rust with rustup."
command -v rustup >/dev/null 2>&1 || die "rustup was not found. Install rustup."

if ! rustup target list --installed 2>/dev/null | grep -qx "$TARGET"; then
  printf 'ERROR: Rust target %s is not installed.\nRun exactly:\n  rustup target add %s\n' "$TARGET" "$TARGET" >&2
  exit 2
fi

MINGW_CC="${MINGW_CC:-}"
if [[ -z "$MINGW_CC" ]]; then
  for candidate in x86_64-w64-mingw32-gcc x86_64-w64-mingw32-gcc-posix; do
    if command -v "$candidate" >/dev/null 2>&1; then
      MINGW_CC="$candidate"; break
    fi
  done
fi
[[ -n "$MINGW_CC" ]] && command -v "$MINGW_CC" >/dev/null 2>&1 || {
  cat >&2 <<'EOF'
ERROR: MinGW-w64 x86_64 linker not found.
Install a cross compiler (this script will not do it):
  Debian/Ubuntu: sudo apt-get install gcc-mingw-w64-x86-64
  Fedora:        sudo dnf install mingw64-gcc
  Arch:          sudo pacman -S mingw-w64-gcc
EOF
  exit 2
}

log "AegisCare Windows GNU cross-build"
log "  root:   $ROOT"
log "  target: $TARGET"
log "  linker: $(command -v "$MINGW_CC")"
if ((CHECK_ONLY)); then
  log "Prerequisite check passed. No build was performed."
  exit 0
fi

if [[ -z "$VERSION" ]]; then
  VERSION="$(sed -n 's/^version = "\([^"]*\)"/\1/p' "$ROOT/Cargo.toml" | head -n 1)"
fi
[[ -n "$VERSION" ]] || die "could not determine the workspace version; pass --version"
[[ "$VERSION" =~ ^[0-9]+\.[0-9]+\.[0-9]+(\.[0-9]+)?$ ]] \
  || die "version must be numeric x.y.z or x.y.z.w (got: $VERSION)"
log "  version: $VERSION"

export CARGO_INCREMENTAL=0
export CARGO_TARGET_X86_64_PC_WINDOWS_GNU_LINKER="$MINGW_CC"
export CC_x86_64_pc_windows_gnu="$MINGW_CC"
export AR_x86_64_pc_windows_gnu="x86_64-w64-mingw32-ar"

log "Building with cargo (release, $TARGET)..."
(cd "$ROOT" && cargo build --release --target "$TARGET" --locked --workspace)

TARGET_DIR="$(
  cd "$ROOT" && python3 -c 'import json,subprocess; print(json.loads(subprocess.check_output(["cargo","metadata","--no-deps","--format-version","1"]))["target_directory"])'
)"
RELEASE_DIR="$TARGET_DIR/$TARGET/release"
PKG_NAME="aegis-care-${VERSION}-win64-gnu"
PKG="$OUT/$PKG_NAME"
rm -rf -- "$PKG"
mkdir -p "$PKG"

MISSING=0
copy_exe() {
  local dest_name="$1" required="$2"; shift 2
  local source_name="" candidate source
  for candidate in "$@"; do
    if [[ -f "$RELEASE_DIR/$candidate.exe" ]]; then
      source_name="$candidate"
      break
    fi
  done
  if [[ -z "$source_name" ]]; then
    if [[ "$required" == "required" ]]; then
      warn "missing required executable (tried: $*)"
      MISSING=1
    else
      warn "optional executable not built: $dest_name"
    fi
    return
  fi
  source="$RELEASE_DIR/$source_name.exe"
  install -m 0755 "$source" "$PKG/$dest_name.exe"
  cp -p "$ROOT/packaging/windows/app.manifest" "$PKG/$dest_name.exe.manifest"
  log "  packed $dest_name.exe <- $source_name.exe"
}

copy_exe "aegis" required "aegis" "asc"
copy_exe "aegis-gui" required "aegis-gui" "asc-gui"
copy_exe "AegisService" required "AegisService" "ASCService"
copy_exe "AegisTray" required "AegisTray" "ASCTray"

if ((MISSING)) && ((ALLOW_MISSING_BINS == 0)); then
  die "required AegisCare executables are missing; fix the build or pass --allow-missing-bins"
fi
if ! find "$PKG" -maxdepth 1 -type f -name '*.exe' | grep -q .; then
  die "no executables were packaged"
fi

log "Staging resources..."
"$ROOT/scripts/stage-resources.sh" --quiet
python3 - "$ROOT/resources" "$PKG" <<'PY'
import hashlib
import json
import os
import shutil
import sys

root, payload = sys.argv[1], sys.argv[2]
with open(os.path.join(root, "manifest.json"), "r", encoding="utf-8") as handle:
    manifest = json.load(handle)
if not manifest.get("files"):
    raise SystemExit("resources/manifest.json contains no files")
lines = [
    "# AegisCare original resource manifest",
    "# Generated by scripts/build-windows-gnu.sh from resources/manifest.json",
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
    target = os.path.join(payload, *parts)
    os.makedirs(os.path.dirname(target), exist_ok=True)
    shutil.copy2(source, target)
    lines.append(f"{actual}  {relative}")

shutil.copy2(os.path.join(root, "manifest.json"),
             os.path.join(payload, "RESOURCE-MANIFEST.json"))
with open(os.path.join(payload, "RESOURCE-MANIFEST.sha256"), "w", encoding="utf-8") as handle:
    handle.write("\n".join(lines) + "\n")
print(f"  copied {len(manifest['files'])} resource file(s)")
PY

mkdir -p "$PKG/docs"
for doc in docs/WINDOWS.md docs/BUILD.md docs/RELEASE.md LICENSE NOTICE packaging/README.md; do
  [[ -f "$ROOT/$doc" ]] || continue
  name="$(basename "$doc")"
  [[ "$name" == "README.md" ]] && name="PACKAGING.md"
  install -m 0644 "$ROOT/$doc" "$PKG/docs/$name"
done

cat > "$PKG/README.txt" <<EOF
AegisCare $VERSION - Windows x86_64 MinGW cross-build
================================================================================

This is a smoke-test artifact. It is unsigned, was not tested on Windows and
must not be published as the primary Windows release. Use the MSVC build and
Inno Setup/MSI from packaging/windows/ for releases.

Executables:
  aegis-gui.exe     desktop application
  aegis.exe         command line
  AegisService.exe  background scheduler and local IPC
  AegisTray.exe     optional tray helper

No licence key, activation, trial or online account is required.

Service:
  sc.exe query AegisCareService
  sc.exe create AegisCareService binPath= "<install>\\AegisService.exe" start= demand
  sc.exe start AegisCareService
  sc.exe delete AegisCareService

User data: %APPDATA%\\AegisCare (never written by this archive).
EOF

cat > "$OUT/BUILD-INFO.json" <<EOF
{
  "product": "AegisCare",
  "package": "$PKG_NAME",
  "version": "$VERSION",
  "target": "$TARGET",
  "profile": "release",
  "toolchain": "$(rustc --version)",
  "cargo": "$(cargo --version)",
  "commit": "$(git -C "$ROOT" rev-parse --short=12 HEAD 2>/dev/null || echo unknown)",
  "signed": false,
  "clean_room": true,
  "installer": false,
  "notes": "MinGW smoke build; unsigned and not Windows-tested"
}
EOF

ZIP="$OUT/$PKG_NAME.zip"
rm -f -- "$ZIP"
if command -v zip >/dev/null 2>&1; then
  (cd "$OUT" && zip -qr "$ZIP" "$PKG_NAME")
  log "  zip: $ZIP"
else
  warn "zip is not installed; package tree left at $PKG"
fi

(
  cd "$OUT"
  : > SHA256SUMS
  find . -maxdepth 1 -type f \( -name "$PKG_NAME.zip" -o -name 'BUILD-INFO.json' \) \
    -printf '%f\n' | LC_ALL=C sort | xargs -r sha256sum >> SHA256SUMS
)

log ""
log "GNU cross-build complete: $PKG"
log "Reminder: release artifacts come from packaging/windows/build.ps1 on Windows/MSVC."

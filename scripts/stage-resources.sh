#!/usr/bin/env bash
# Stage the original AegisCare resource bundle, or verify an existing one.
#
# Staging is delegated to `xtask stage-resources`, which generates only
# original content (English strings, sample config, original rule sets, notes)
# and keeps user-owned imports under resources/local/.
#
# This wrapper adds two release gates that must not be skipped:
#   * resources/manifest.json is re-verified against disk (size + SHA-256);
#   * every staged file is hashed and compared with reference/asc/.
#
# --from-install <dir> is local-only: it links/copies the user's own IObit
# language, skin, config, update, database and adblock files into
# resources/local/. That directory is git-ignored and excluded from installers.
# It is never part of resources/manifest.json and never packaged.
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
RESOURCES="$ROOT/resources"
REFERENCE="$ROOT/reference/asc"

CHECK_ONLY=0
QUIET=0
ALLOW_VENDOR_MATCH=0
PASSTHRU=()

log() { if ((QUIET == 0)); then printf '%s\n' "$*"; fi; }
warn() { printf 'WARNING: %s\n' "$*" >&2; }
die() { printf 'ERROR: %s\n' "$*" >&2; exit 1; }

usage() {
  cat <<'EOF'
Usage:
  scripts/stage-resources.sh [xtask stage-resources options]
  scripts/stage-resources.sh --check
  scripts/stage-resources.sh --from-install DIR

Options handled here:
  --check               Verify resources/manifest.json and the clean-room hash
                        gate; do not write anything.
  --quiet               Suppress wrapper progress messages.
  --allow-vendor-match  Override the clean-room gate. Never use for a release.
  -h, --help            Show this help.

Options passed to xtask:
  --from-install DIR    Link/copy the user's own IObit assets into
                        resources/local/ (local-only, never packaged).
  --resources DIR       Resource output directory (default: resources).
  --dry-run             Show what would be written.

Clean-room rule:
  resources/ may contain only original AegisCare content or third-party content
  with a redistribution-compatible licence. Third-party product files belong
  only in resources/local/ via --from-install.
EOF
}

verify_manifest() {
  command -v python3 >/dev/null 2>&1 \
    || die "python3 is required to verify resources/manifest.json"
  python3 - "$RESOURCES" <<'PY'
import hashlib
import json
import os
import sys

root = sys.argv[1]
manifest_path = os.path.join(root, "manifest.json")
if not os.path.isfile(manifest_path):
    print(f"ERROR: missing manifest: {manifest_path}", file=sys.stderr)
    print("Run: scripts/stage-resources.sh", file=sys.stderr)
    sys.exit(1)

try:
    with open(manifest_path, "r", encoding="utf-8") as handle:
        manifest = json.load(handle)
except Exception as exc:
    print(f"ERROR: cannot parse {manifest_path}: {exc}", file=sys.stderr)
    sys.exit(1)

errors = []
files = manifest.get("files")
if not isinstance(files, list) or not files:
    print("ERROR: manifest contains no files", file=sys.stderr)
    sys.exit(1)

for entry in files:
    rel = entry.get("path", "")
    source = str(entry.get("source", "")).replace("\\", "/")
    if source.startswith("reference/") or "/reference/" in source:
        errors.append(f"{rel}: manifest source points into reference/: {source}")
        continue
    parts = rel.split("/")
    if (
        not rel
        or os.path.isabs(rel)
        or ".." in parts
        or parts[0] == "local"
        or "\\" in rel
    ):
        errors.append(f"{rel or '<empty>'}: unsafe path in manifest")
        continue
    absolute = os.path.join(root, *parts)
    if not os.path.isfile(absolute):
        errors.append(f"{rel}: missing file")
        continue
    size = os.path.getsize(absolute)
    if size != entry.get("bytes"):
        errors.append(f"{rel}: size mismatch (manifest {entry.get('bytes')}, disk {size})")
        continue
    digest = hashlib.sha256()
    with open(absolute, "rb") as handle:
        for chunk in iter(lambda: handle.read(1024 * 1024), b""):
            digest.update(chunk)
    actual = digest.hexdigest()
    if actual != entry.get("sha256"):
        errors.append(f"{rel}: sha256 mismatch")

if errors:
    for problem in errors[:20]:
        print(f"ERROR: {problem}", file=sys.stderr)
    if len(errors) > 20:
        print(f"ERROR: ... and {len(errors) - 20} more", file=sys.stderr)
    sys.exit(1)

print(f"manifest OK: {len(files)} original resource files")
PY
}

cleanroom_check() {
  if [[ ! -d "$REFERENCE" ]]; then
    warn "reference/asc is absent; cannot run the clean-room hash gate"
    return 0
  fi

  local ref_hashes dest_hashes matches
  ref_hashes="$(mktemp)"
  dest_hashes="$(mktemp)"
  matches="$(mktemp)"

  find "$REFERENCE" -type f -size +0 -print0 \
    | xargs -0 -r sha256sum \
    | awk '{print $1}' \
    | LC_ALL=C sort -u > "$ref_hashes"

  find "$RESOURCES" -type f -size +0 \
    ! -path "$RESOURCES/local/*" \
    ! -path "$RESOURCES/dist/*" \
    ! -name '.gitkeep' \
    -print0 \
    | xargs -0 -r sha256sum > "$dest_hashes"

  awk 'NR == FNR { ref[$1] = 1; next }
       { h = $1; p = $0; sub(/^[^ ]+  /, "", p); if (h in ref) print p }' \
    "$ref_hashes" "$dest_hashes" > "$matches"

  if [[ -s "$matches" ]]; then
    if ((ALLOW_VENDOR_MATCH)); then
      warn "clean-room gate overridden; these files match reference/asc:"
      sed 's/^/  /' "$matches" >&2
    else
      printf 'ERROR: clean-room gate failed. These resource files are byte-identical\n' >&2
      printf 'to proprietary files under reference/asc:\n' >&2
      sed 's/^/  /' "$matches" >&2
      printf '\nRemove them from resources/. Vendor assets belong only in\n' >&2
      printf 'resources/local via: scripts/stage-resources.sh --from-install DIR\n' >&2
      rm -f -- "$ref_hashes" "$dest_hashes" "$matches"
      exit 3
    fi
  else
    log "clean-room hash gate: no resource file matches reference/asc"
  fi

  rm -f -- "$ref_hashes" "$dest_hashes" "$matches"
}

while (($#)); do
  case "$1" in
    --check) CHECK_ONLY=1; shift ;;
    --quiet) QUIET=1; shift ;;
    --allow-vendor-match) ALLOW_VENDOR_MATCH=1; shift ;;
    --resources)
      [[ $# -ge 2 ]] || die "--resources requires a directory"
      RESOURCES="$2"
      [[ "$RESOURCES" = /* ]] || RESOURCES="$ROOT/$RESOURCES"
      PASSTHRU+=("--resources" "$2")
      shift 2
      ;;
    --resources=*)
      RESOURCES="${1#*=}"
      [[ "$RESOURCES" = /* ]] || RESOURCES="$ROOT/$RESOURCES"
      PASSTHRU+=("$1")
      shift
      ;;
    --from-install)
      [[ $# -ge 2 ]] || die "--from-install requires a directory"
      PASSTHRU+=("--from-install" "$2")
      shift 2
      ;;
    --from-install=*)
      PASSTHRU+=("$1")
      shift
      ;;
    --dry-run)
      PASSTHRU+=("--dry-run")
      shift
      ;;
    -h|--help) usage; exit 0 ;;
    *) die "unknown option: $1 (try --help)" ;;
  esac
done

if ((CHECK_ONLY)); then
  [[ ${#PASSTHRU[@]} -eq 0 ]] || die "--check cannot be combined with staging options"
  verify_manifest
  cleanroom_check
  exit 0
fi

if [[ ! -d "$ROOT/reference/asc" ]]; then
  warn "reference/asc is absent; clean-room gate will be skipped"
fi

command -v cargo >/dev/null 2>&1 \
  || die "cargo was not found; install Rust stable (this script does not install toolchains)"

log "Staging original resources with xtask"
if (( ${#PASSTHRU[@]} > 0 )); then
  cargo run -q -p xtask -- stage-resources "${PASSTHRU[@]}"
else
  cargo run -q -p xtask -- stage-resources
fi

verify_manifest
cleanroom_check
log "Resources are clean-room safe. resources/local/ is excluded from packaging."

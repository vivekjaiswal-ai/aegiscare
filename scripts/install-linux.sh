#!/usr/bin/env bash
# Install a staged AegisCare Linux tree.
#
# System install (default):
#   /opt/aegiscare                      binaries, resources, docs
#   /usr/share/applications             desktop entry
#   /usr/share/icons/hicolor            icons
#   /usr/share/metainfo                 AppStream metadata
#   /usr/lib/systemd/user               AegisCare user service (not enabled)
#   ~/.local/bin/aegis                  CLI link for the invoking user
#
# User install:
#   ~/.local/opt/aegiscare, ~/.local/share, ~/.config/systemd/user
#
# User data under ~/.config/aegiscare is never touched.
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
STAGED=""
PREFIX="/opt/aegiscare"
USER_MODE=0
ENABLE_SERVICE=0

log() { printf '%s\n' "$*"; }
warn() { printf 'WARNING: %s\n' "$*" >&2; }
die() { printf 'ERROR: %s\n' "$*" >&2; exit 1; }

usage() {
  cat <<'EOF'
Usage: scripts/install-linux.sh [options]

Options:
  --staged DIR     Staged aegis-care-*-linux-* directory
                   (default: newest under dist/)
  --prefix DIR     Install prefix (default: /opt/aegiscare)
  --user           Install under ~/.local without sudo
  --enable-service Enable and start the systemd --user service
  -h, --help       Show this help

The application has no licence key, activation or online account.
Uninstall manually: remove the prefix, the desktop/icon files, the user unit,
and the ~/.local/bin/aegis link. ~/.config/aegiscare is user data.
EOF
}

while (($#)); do
  case "$1" in
    --staged)
      [[ $# -ge 2 ]] || die "--staged requires a directory"
      STAGED="$2"; shift 2 ;;
    --staged=*) STAGED="${1#*=}"; shift ;;
    --prefix)
      [[ $# -ge 2 ]] || die "--prefix requires a directory"
      PREFIX="$2"; shift 2 ;;
    --prefix=*) PREFIX="${1#*=}"; shift ;;
    --user) USER_MODE=1; shift ;;
    --enable-service) ENABLE_SERVICE=1; shift ;;
    -h|--help) usage; exit 0 ;;
    *) die "unknown option: $1 (try --help)" ;;
  esac
done

if [[ -z "$STAGED" ]]; then
  STAGED="$(find "$ROOT/dist" -maxdepth 1 -type d -name 'aegis-care-*-linux-*' -printf '%T@ %p\n' 2>/dev/null \
    | LC_ALL=C sort -nr | head -n 1 | cut -d' ' -f2-)"
fi
[[ -n "$STAGED" && -d "$STAGED" ]] || die "no staged Linux package found; run scripts/build-linux.sh first"
STAGED="$(cd "$STAGED" && pwd)"
for binary in aegis aegis-gui AegisService AegisTray; do
  [[ -x "$STAGED/$binary" ]] || die "invalid staged tree, missing $binary: $STAGED"
done

if ((USER_MODE)); then
  [[ "$PREFIX" == "/opt/aegiscare" ]] && PREFIX="$HOME/.local/opt/aegiscare"
  DATA_HOME="${XDG_DATA_HOME:-$HOME/.local/share}"
  BIN_HOME="$HOME/.local/bin"
  UNIT_HOME="${XDG_CONFIG_HOME:-$HOME/.config}/systemd/user"
  run() { "$@"; }
else
  if ((EUID == 0)); then
    run() { "$@"; }
  else
    command -v sudo >/dev/null 2>&1 || die "sudo is required for a system install; use --user instead"
    run() { sudo "$@"; }
  fi
  DATA_HOME="/usr/share"
  BIN_HOME="$HOME/.local/bin"
  UNIT_HOME="/usr/lib/systemd/user"
fi

log "Installing AegisCare"
log "  staged: $STAGED"
log "  prefix: $PREFIX"
log "  mode:   $([[ $USER_MODE -eq 1 ]] && echo user || echo system)"

run install -d "$PREFIX"
run cp -a "$STAGED/." "$PREFIX/"

run install -d "$DATA_HOME/applications" "$DATA_HOME/metainfo" "$UNIT_HOME"
if [[ -f "$STAGED/share/applications/aegis-care.desktop" ]]; then
  run install -m 0644 "$STAGED/share/applications/aegis-care.desktop" \
    "$DATA_HOME/applications/aegis-care.desktop"
fi
if [[ -f "$STAGED/share/metainfo/io.github.aegiscare.appdata.xml" ]]; then
  run install -m 0644 "$STAGED/share/metainfo/io.github.aegiscare.appdata.xml" \
    "$DATA_HOME/metainfo/io.github.aegiscare.appdata.xml"
fi

for icon in "$STAGED"/share/icons/hicolor/*/apps/aegis.png; do
  [[ -f "$icon" ]] || continue
  relative="${icon#"$STAGED"/share/icons/hicolor/}"
  run install -Dm644 "$icon" "$DATA_HOME/icons/hicolor/$relative"
done

if [[ -f "$STAGED/share/systemd/user/aegiscare.service" ]]; then
  unit_tmp="$(mktemp)"
  sed "s|/opt/aegiscare|$PREFIX|g" \
    "$STAGED/share/systemd/user/aegiscare.service" > "$unit_tmp"
  run install -m 0644 "$unit_tmp" "$UNIT_HOME/aegiscare.service"
  rm -f "$unit_tmp"
fi

mkdir -p "$BIN_HOME"
ln -sfn "$PREFIX/aegis" "$BIN_HOME/aegis"
ln -sfn "$PREFIX/aegis-gui" "$BIN_HOME/aegis-gui"
if ((USER_MODE == 0)); then
  run ln -sfn "$PREFIX/aegis" /usr/local/bin/aegis
  run ln -sfn "$PREFIX/aegis-gui" /usr/local/bin/aegis-gui
fi

if ((ENABLE_SERVICE)); then
  if command -v systemctl >/dev/null 2>&1; then
    systemctl --user daemon-reload || warn "systemctl --user daemon-reload failed"
    systemctl --user enable --now aegiscare.service || warn "could not enable aegiscare.service"
  else
    warn "systemctl not found; enable $UNIT_HOME/aegiscare.service manually"
  fi
else
  log "Service unit installed but not enabled:"
  log "  systemctl --user daemon-reload"
  log "  systemctl --user enable --now aegiscare.service"
fi

log ""
log "Installed. Run: aegis-gui   (CLI: aegis scan --json)"
log "User data: ~/.config/aegiscare (preserved on uninstall)"

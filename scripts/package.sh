#!/usr/bin/env bash
# Build the AegisCare package for the host platform.
#
# Linux  -> scripts/build-linux.sh
# macOS  -> scripts/build-macos.sh
# Windows -> use packaging/windows/build.ps1 (PowerShell)
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"

case "$(uname -s)" in
  Linux)
    exec "$ROOT/scripts/build-linux.sh" "$@"
    ;;
  Darwin)
    exec "$ROOT/scripts/build-macos.sh" "$@"
    ;;
  MINGW*|MSYS*|CYGWIN*)
    printf 'On Windows use: powershell -File packaging/windows/build.ps1\n' >&2
    exit 2
    ;;
  *)
    printf 'Unsupported host: %s\n' "$(uname -s)" >&2
    exit 2
    ;;
esac

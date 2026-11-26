#!/usr/bin/env bash
# Linux convenience wrapper for the Windows GNU smoke package.
# For release Windows artifacts use packaging/windows/build.ps1 on Windows/MSVC.
set -euo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
exec "$ROOT/scripts/build-windows-gnu.sh" "$@"

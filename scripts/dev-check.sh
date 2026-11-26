#!/usr/bin/env bash
# Formatting, optional clippy, and workspace tests. Forwards flags (--clippy, --no-test).
set -euo pipefail
cd "$(dirname "$0")/.."
exec cargo run -q -p xtask -- check "$@"

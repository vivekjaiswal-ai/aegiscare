#!/usr/bin/env bash
# Time `asc scan --json` against a generated temporary junk tree.
set -euo pipefail
cd "$(dirname "$0")/.."
exec cargo run -q -p xtask -- bench-scan "$@"

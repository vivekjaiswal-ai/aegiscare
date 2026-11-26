#!/usr/bin/env bash
# Environment, target, reference-install and resource diagnostics.
set -euo pipefail
cd "$(dirname "$0")/.."
exec cargo run -q -p xtask -- doctor "$@"

#!/usr/bin/env bash
# RightPass gate door. CI runs `rightkit-gate --to compile` from @rightkit/release directly; this file is the
# same call for a local run, and a change to it counts as a Rust change in CI.
set -euo pipefail
cd "$(dirname "$0")/.."
exec pnpm exec rightkit-gate --to compile "$@"

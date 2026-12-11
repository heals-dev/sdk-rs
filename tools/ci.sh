#!/usr/bin/env bash
# The checks CI runs: formatting, clippy (warnings are errors), tests, and
# a known-vulnerability audit of every dependency.
set -euo pipefail
cd "$(dirname "$0")/.."
cargo fmt --check
cargo clippy --all-targets -- -D warnings
cargo test
cargo audit

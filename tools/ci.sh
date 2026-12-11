#!/usr/bin/env bash
# The checks CI runs: formatting, clippy (warnings are errors), tests, and the
# dependencies: Cargo.lock is used as committed (--locked, no silent updates),
# and every crate in it is audited for known vulnerabilities.
set -euo pipefail
cd "$(dirname "$0")/.."
cargo fetch --locked
cargo fmt --check
cargo clippy --locked --all-targets -- -D warnings
cargo test --locked
cargo audit

#!/usr/bin/env bash
# Run the core's fuzz tests as WebAssembly. A panic cannot be caught there,
# so an input that makes a dependency panic, which the guards in
# crates/core/src/mls.rs turn into an error in the CLI, would stop the web
# client. Needs Node.js, and wasm-bindgen-cli from scripts/build-wasm.sh.
set -euo pipefail
cd "$(dirname "$0")/.."

export CARGO_TARGET_WASM32_UNKNOWN_UNKNOWN_RUNNER=wasm-bindgen-test-runner
fuzz=(cargo test --locked -p thrum-core --test fuzz --target wasm32-unknown-unknown)

# As shipped.
"${fuzz[@]}" --release

# With overflow checks and debug assertions, which show a fault before it
# does harm. tls_codec's are left out: it asserts on a malformed length only
# in debug builds, and returns an error in the build users get.
"${fuzz[@]}" --config 'profile.dev.package.tls_codec.debug-assertions=false'

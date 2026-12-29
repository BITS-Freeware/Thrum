# Contributing

Thrum is a small, trustworthy messenger. Contributions that keep it small
and trustworthy are welcome.

## Building and testing

Rust 1.100 (the version in `rust-toolchain.toml`) and Node 26.

```sh
cargo fmt --all -- --check   # formatting
cargo clippy --all-targets -- -D warnings   # lint
cargo test                   # unit and integration tests
./scripts/build-wasm.sh      # web client wasm, pinned wasm-bindgen-cli 0.2.130
(cd web && npm ci && npm run build)
```

The server's and the CLI's tests use SQLite unless `THRUM_TEST_DB_URL` names
a PostgreSQL server where they may create databases:

```sh
THRUM_TEST_DB_URL=postgres://thrum@localhost:5432/thrum_test \
  cargo test -p thrum-server -p thrum-cli
```

`./scripts/test-container.sh` builds the Docker image and checks what the
self-hosting guide says about it. It needs port 8080 free.

A change to the schema also has to open the databases that earlier releases
left: `crates/server/tests/upgrade.rs` loads dumps of them, and
`crates/server/tests/fixtures/make-old-database.sh` makes a dump for a new
release.

CI runs the Rust checks, then builds the wasm package from source before the
web build and the browser tests. Generated wasm is not committed. Please run
the checks locally before pushing.

## Fuzzing

Every parser that reads data from the network is fuzz-tested; the inventory
and the reasoning live in `docs/decisions/0011-fuzz-testing.md`. Two layers:

1. **In CI** — `cargo test` includes `crates/{core,server,cli}/tests/fuzz.rs`:
   thousands of deterministic random and mutated inputs per parser, checking
   that parsing is total (no panics) and that MLS group state survives
   garbage. These run everywhere, no extra setup.
2. **Coverage-guided, locally** — libFuzzer targets under `fuzz/` (a separate
   crate, nightly toolchain). Run from the repository root, as `cargo fuzz`
   looks for `fuzz/Cargo.toml` relative to the working directory:

   ```sh
   cargo install cargo-fuzz
   cargo +nightly fuzz run envelope       # also: app_message, frames,
   cargo +nightly fuzz run mls_process    #       names
   ```

   Runs are not timed in CI; run them for a few minutes before touching a
   parser. Any crash input lands in `fuzz/artifacts/` and should become a
   regression test in the stable layer.

When you add a network-facing parser, add a target in both layers.

## Project layout

- `crates/core` — protocol types and client logic, no I/O.
- `crates/server` — the axum/tokio server.
- `crates/cli` — the command line client and end-to-end test driver.
- `web/` — the TypeScript web client (from M6).
- `docs/` — architecture, threat model, and one decision per file in
  `docs/decisions/`.

## How we work

- Milestones live in [ROADMAP.md](ROADMAP.md); current state in
  [STATUS.md](STATUS.md).
- Changes to the architecture, the stack, the scope, or a security property
  need a decision record: add a numbered file to `docs/decisions/`, or mark
  an older one replaced.
- Fix the cause, not the symptom. When there is a choice between a complete,
  lasting fix and a quicker, partial, or temporary one, take the complete one:
  fix every instance of the defect, migrate existing data, add a test for the
  failure that happened, and update the docs in the same change. A retry, a
  sleep, a widened timeout, or a skipped test is not a fix. If an interim step
  cannot be avoided, label it as temporary where it lives and open an issue for
  the complete fix before it merges.
- Use only published cryptographic protocols, as published, through the
  platform's implementation or a maintained and widely used library's. Thrum
  has no key agreement, key wrapping, or encryption scheme of its own, and
  takes none. Settle a new use of cryptography, or a change to one, in a
  decision record before writing the code.
- Keep commits small and green; write commit messages about the code.
- This is a public repository: never commit secrets, tokens, or personal
  data, and keep test fixtures to obviously fake values.

## License

By contributing you agree that your contributions are licensed under the
GNU Affero General Public License v3.0, the license of the project
([LICENSE](LICENSE)).

# Status

Thrum 0.2.2 is the current release.
It is a security release on top of 0.2.1; see `CHANGELOG.md` and the
repository's security advisories.

The server, CLI, and web client speak the same protocol. Self-hosting
defaults bind to loopback, the container runs as a dedicated user, and the
web client's WebAssembly is built in CI and in the image rather than stored
in git.

`main` has moved on to post-quantum key agreement (roadmap M8, decision
0023): one hybrid MLS ciphersuite, ML-KEM-768 with X25519, and a CLI whose
TLS offers the hybrid exchange first. It does not interoperate with 0.2.x,
and clients start over with fresh state. The release waits for the
simulator's post-quantum checks.

See [CHANGELOG.md](CHANGELOG.md) for what changed and
[docs/self-hosting.md](docs/self-hosting.md) for how to run a server.

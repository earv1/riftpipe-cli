# riftpipe-cli

Standalone generic CLI binary (`riftpipe`) and server container image (`ghcr.io/earv1/riftpipe-server`) built on the [`earv1/riftpipe`](https://github.com/earv1/riftpipe) Rust library.

## Install

### Homebrew (macOS & Linux)

```sh
brew install earv1/tap/riftpipe
```

### Shell installer (macOS & Linux)

Downloads the matching prebuilt archive, verifies it against the release `SHA256SUMS.txt`, and installs `riftpipe` into `~/.local/bin` (override with `RIFTPIPE_INSTALL_DIR` or pin a release with `RIFTPIPE_VERSION=v0.2.1`):

```sh
curl -fsSL https://raw.githubusercontent.com/earv1/riftpipe-cli/main/install.sh | sh
```

### Prebuilt archives or from source

Prebuilt tarballs (`aarch64-apple-darwin`, `x86_64-apple-darwin`, static `x86_64-unknown-linux-musl`, static `aarch64-unknown-linux-musl`) and unified `SHA256SUMS.txt` are published on [Releases](https://github.com/earv1/riftpipe-cli/releases).

To build from source with a recent stable Rust toolchain:

```sh
cargo install --locked --git https://github.com/earv1/riftpipe-cli riftpipe-cli
```

## Commands

- **File & folder sharing (expiring `inv1.…` invites)**:
  - `riftpipe share <file|dir> [--mode rw|ro|drop] [--ttl 72h] [--uses 1] [--auto-approve] [--format text|md|json] [--name <label>] [--service]`
  - `riftpipe join <inv1...> [dest] [--once] [--timeout 120s] [--file] [--name <label>] [--service]`
  - `riftpipe shares <list|status|stop>`
  - `riftpipe peers <list|revoke>`
  - `riftpipe invite <add|create|list|revoke|serve|join>`
- **Direct peer-to-peer sync & pipes**:
  - `riftpipe connect <ticket|browser-link|connection-id> <dir> ...` / `riftpipe connect --accept <dir> ...`
  - `riftpipe host <dir> ...`
  - `riftpipe pipe share <file|dir> ...` / `riftpipe pipe join <ticket> <file|dir> ...`
- **Access & membership administration**:
  - `riftpipe device-id <dir>`
  - `riftpipe requests <dir>` / `riftpipe members <dir>` / `riftpipe approve <dir> <device-id|safety-code>`
  - `riftpipe access <dir> [restricted|viewer|editor]`
  - `riftpipe grant <dir> <device-id>` / `riftpipe revoke <dir> <device-id>`
  - `riftpipe resync <dir>` / `riftpipe delegate-claim <dir> <device-id>` / `riftpipe claim <dir>`
- **Server, static host, utilities**:
  - `riftpipe server [--always-on]` (multi-arch OCI image at `ghcr.io/earv1/riftpipe-server`, compose stack in `deploy/docker-compose.server.yml`)
  - `riftpipe serve <dir> [--port 8080]`
  - `riftpipe query <dir> <table> [--where f=v]...`
  - `riftpipe signal` / `riftpipe pkarr-relay` / `riftpipe webrtc-echo` / `riftpipe text`

## Related Repositories

- [`earv1/riftpipe`](https://github.com/earv1/riftpipe) — core Rust library (`riftpipe`, `riftpipe-core`) and WebAssembly bindings (`riftpipe-web`)
- [`earv1/riftboard`](https://github.com/earv1/riftboard) — kanban web/CLI/TUI app and `riftboard-sync` daemon
- [`earv1/riftpipe-telemetry`](https://github.com/earv1/riftpipe-telemetry) — Postgres/TimescaleDB telemetry collector (`riftpipe-telemetry`)

## License

Dual-licensed under [MIT](LICENSE-MIT) or [Apache-2.0](LICENSE-APACHE), at your option.

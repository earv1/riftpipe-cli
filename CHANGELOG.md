# Changelog

## [0.2.1] - 2026-12-23

- Switched Linux release archives to static `x86_64-unknown-linux-musl` and `aarch64-unknown-linux-musl` binaries (`+crt-static`, verified zero `NEEDED` dynamic libs) and updated `deploy/server.Dockerfile` to match.
- Published unified 4-target `SHA256SUMS.txt` alongside per-archive `.sha256` files on every GitHub Release.
- Added portable POSIX `install.sh` (`curl -fsSL https://raw.githubusercontent.com/earv1/riftpipe-cli/main/install.sh | sh`) with SHA-256 verification against `SHA256SUMS.txt`.
- Automated `earv1/homebrew-tap` (`Formula/riftpipe.rb`) updates on stable `v*` releases (`brew install earv1/tap/riftpipe`).
- Upgraded `riftpipe` and `riftpipe-core` dependencies to `v0.2.1` (updating `riftpipe share --format md` and `riftpipe invite add --format md` install footers to advertise Homebrew and `curl | sh`).

## [0.2.0] - 2026-12-23

- Upgraded `riftpipe` and `riftpipe-core` dependencies to `v0.2.0` with `default-features = false` and explicit minimal feature selection.
- Modernized CLI argument parsing across all subcommands (`src/main.rs`, `src/share.rs`, `src/invite.rs`) to `clap` v4 derive while preserving backwards compatibility for all flags, aliases, positional arguments, and exit codes.
- Added `--version` / `-V` support and structured `--help` output across all commands and subcommands.

## [0.1.26] - 2026-12-22

- Initial standalone `riftpipe-cli` release split out of [`earv1/riftpipe`](https://github.com/earv1/riftpipe) (consuming `riftpipe` and `riftpipe-core` `v0.1.26`).
- Ships the generic `riftpipe` CLI (`share`, `join`, `shares`, `peers`, `invite`, `pipe`, `connect`, `host`, `server`, `serve`, `signal`, `query`, `device-id`, `requests`, `members`, `approve`, `access`, `grant`, `revoke`, `resync`, `claim`, `delegate-claim`, `pkarr-relay`, `webrtc-echo`, `text`).
- Ships `deploy/server.Dockerfile` (`ghcr.io/earv1/riftpipe-server`), `deploy/signal.Dockerfile`, `deploy/docker-compose.server.yml`, and the `nvim/` Neovim bridge.
- App-specific board management moved to [`earv1/riftboard`](https://github.com/earv1/riftboard) (`riftboard-sync`), and the Postgres telemetry collector moved to [`earv1/riftpipe-telemetry`](https://github.com/earv1/riftpipe-telemetry) (`riftpipe-telemetry`).

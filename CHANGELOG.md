# Changelog

## [0.1.26] - 2026-12-22

- Initial standalone `riftpipe-cli` release split out of [`earv1/riftpipe`](https://github.com/earv1/riftpipe) (consuming `riftpipe` and `riftpipe-core` `v0.1.26`).
- Ships the generic `riftpipe` CLI (`share`, `join`, `shares`, `peers`, `invite`, `pipe`, `connect`, `host`, `server`, `serve`, `signal`, `query`, `device-id`, `requests`, `members`, `approve`, `access`, `grant`, `revoke`, `resync`, `claim`, `delegate-claim`, `pkarr-relay`, `webrtc-echo`, `text`).
- Ships `deploy/server.Dockerfile` (`ghcr.io/earv1/riftpipe-server`), `deploy/signal.Dockerfile`, `deploy/docker-compose.server.yml`, and the `nvim/` Neovim bridge.
- App-specific board management moved to [`earv1/riftboard`](https://github.com/earv1/riftboard) (`riftboard-sync`), and the Postgres telemetry collector moved to [`earv1/riftpipe-telemetry`](https://github.com/earv1/riftpipe-telemetry) (`riftpipe-telemetry`).

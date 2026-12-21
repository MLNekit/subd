# Changelog

All notable changes to this project are documented here.
Format: [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
versioning: [SemVer](https://semver.org/).

## [Unreleased]

### Added

- Per-source tags and multiple collections: `sources[].tags` and
  `collections[]` (`{name, tags, sources}`); `collection` stays as the single
  implicit one. Each collection is published and rotated separately.
- Packaging manifests: deb (`cargo-deb` metadata), rpm spec, AUR PKGBUILD,
  Homebrew formula, Nix package, Guix definition, winget, Scoop.
- Platform matrix (x86_64/arm64 on Linux/macOS/Windows, arm64 Android) with a
  CI build matrix and cross-target `cargo check`.
- Termux recipe for on-device Android use (`docs/TERMUX.md`).
- Incremental retesting: nodes are tested by priority (never tested first, then
  alive, then recently failing); long-dead nodes are retested at most once a day.
- Process-wide DNS cache for the bounded resolver (hosts repeat across nodes).
- `subd bench [config]`: per-phase timings (parse, formats, Xray outbound config,
  naming) on the real pool.

### Planned

See [docs/ROADMAP.md](docs/ROADMAP.md). Next milestone: v0.4 (compatibility).

## [0.3.0] - 2026-12-21

### Added

- `GET /metrics`: Prometheus text with pool/up node counts, per-service counts,
  sweep duration and timestamp, and per-source yields (from the new
  `sources.json` sidecar written by `build`).
- `subd status`: last sweep report, registry and artifact summary.
- Artifact history: the previous artifact is kept as `<collection>.<stamp>.json`
  (`artifact_history`, default 20) so a bad publish can be inspected/rolled back.
- Source health summary in `report.json`.
- `deploy/`: systemd unit and a Windows (NSSM) service recipe.

## [0.2.0] - 2026-12-21

### Added

- `subd validate`: checks the config, paths, token file permissions and the Xray
  binary, prints the effective settings (exit 0/1).
- Leveled logging via `SUBD_LOG` (`error|warn|info|debug`, default `info`).
- Graceful shutdown on SIGINT/SIGTERM (`ctrlc`), including the wait between cycles.
- Registry pruning (`registry_keep_days`, `registry_max_fails`) and a `_schema`
  marker with a migration hook.
- `pruned` counter in `report.json`.

### Changed

- All state files (artifact, pool, report, registry) are written atomically
  (`tmp` + `rename`): a crash never leaves a half-written file.

## [0.1.0] - 2026-12-21

### Added

- `build`: fetch subscription sources (plain or base64 link lists) and parse
  vless, vmess, trojan, ss, hysteria2, tuic and anytls share links.
- Pool policy: TLS/Reality only, `skip-cert-verify` rejected, dedup by
  `uuid@server:port`.
- `check`: TCP pre-check, Xray probes against 11 service groups, persistent
  registry with memory of vanished nodes, entry/exit country labels, published
  allowlist with `🇸🇪→🇳🇱 | YouTube` names.
- Guards: failed, empty or collapsed sweeps keep the previous artifact.
- `serve`: `/share/{col,sub}/<name>` in JSON proxies, base64 links, Clash YAML
  and sing-box JSON, negotiated by User-Agent or `?target=`; optional share token.
- `run`: scheduler wiring build + check + serve on an interval.
- Docker image and compose file, MIT license, CI, unit tests.

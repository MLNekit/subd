# Changelog

All notable changes to this project are documented here.
Format: [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
versioning: [SemVer](https://semver.org/).

## [Unreleased]

### Planned

See [docs/ROADMAP.md](docs/ROADMAP.md). First up: atomic artifact write,
registry schema marker and pruning, graceful shutdown, logging, `subd validate`.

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

# subd

[![ci](https://github.com/MLNekit/subd/actions/workflows/ci.yml/badge.svg)](https://github.com/MLNekit/subd/actions/workflows/ci.yml)

Self-hosted subscription service for a VPN proxy pool. **One binary, one config, one data directory.**

`subd` aggregates public proxy-subscription sources, drops duplicates and plaintext junk,
actively verifies every node against real services through Xray, remembers every node it has
ever seen, and serves the working set to any client.

```
sources ──► parse ──► dedup + policy ──► verify (Xray) ──► publish ──► clients
                                        ▲                                  │
                                        └──────── registry (memory) ◄──────┘
```

## Why

- **Your pool, your machine, your data.** No SaaS, no account, no telemetry. The whole state
  is a folder of JSON files you can back up with `cp`.
- **Minimal by design.** Four dependencies (`serde`, `serde_json`, `ureq`, `base64`), no async
  runtime, no database. The binary does one job.
- **Verified, not guessed.** A node is published only if it answers through Xray to at least
  one real service (YouTube, Telegram, Discord, ...).
- **Nothing is forgotten.** A node that disappears from its source but still works is kept
  alive through the local registry.

## Features

- fetches any number of subscription sources (plain or base64 link lists);
- parses `vless`, `vmess`, `trojan`, `ss`, `hysteria2`, `tuic`, `anytls` share links;
- policy: TLS/Reality only, `skip-cert-verify` nodes rejected, dedup by `uuid@server:port`;
- active verification: TCP pre-check, then Xray probes for 11 service groups
  (YouTube, Google, Telegram, Meta, Discord, X, TikTok, AI, Медиа, Игры, GitHub);
- persistent registry with wins/fails, working services, latency and country cache;
- publishes names like `🇸🇪→🇳🇱 | YouTube, Telegram` (entry flag → exit flag, working services);
- serves the artifact as **JSON proxies, base64 links, Clash/mihomo YAML or sing-box JSON**,
  selected per client by User-Agent or `?target=`;
- guards: a failed or collapsed sweep never overwrites the previous artifact;
- optional share token read from a file (never stored in the config).

## Quick start

```sh
cargo build --release
cp config.example.json config.json   # edit it
./target/release/subd build config.json   # sources -> data/pool.json
./target/release/subd check config.json   # verify + publish data/<collection>.json
./target/release/subd serve config.json   # HTTP on the configured listen address
# or all of it in one long-running process (build + check + serve on an interval):
./target/release/subd run config.json
./target/release/subd validate config.json   # check config, paths, permissions
./target/release/subd bench config.json      # per-phase timings on the current pool
```

## Install

| Where | How |
|---|---|
| Docker | `docker compose up -d --build` (multi-arch image: `docker buildx build --platform linux/amd64,linux/arm64 .`) |
| Any OS with Rust | `cargo install --path .` |
| Linux | systemd unit: `deploy/subd.service` |
| macOS | `cargo install --path .`, run it as a launchd agent (a plist example is planned) |
| Windows | NSSM service recipe: `deploy/README.md` |
| Android | Termux recipe: `docs/TERMUX.md` (serves to `127.0.0.1` for the VPN client) |
| Package managers | `packaging/`: deb (`cargo deb`), rpm, AUR, Homebrew, Nix, Guix, winget, Scoop |

Supported targets: `x86_64`/`aarch64` on Linux, macOS, Windows; `arm64` on
Android. CI checks every target and builds natively on Linux/macOS/Windows.

## Configuration (`config.json`)

| Key | Default | Meaning |
|---|---|---|
| `sources` | required | list of `{ "name", "url" }` subscription sources |
| `data_dir` | `data` | where the pool, registry and artifacts live |
| `listen` | `127.0.0.1:18081` | HTTP listen address for `serve`/`run` |
| `collection` | `all-open-whitelist` | artifact name (served at `/share/col/<name>`) |
| `token_file` | `null` | file with the share token; if set, `?token=` must match |
| `services` | 11 groups | list of `{ "name", "url" }` services to probe |
| `test.workers` | `8` | parallel Xray probes |
| `test.timeout_sec` | `4` | per-request timeout |
| `test.xray_bin` | `xray` | Xray binary used for probing |
| `test.check_url` | Cloudflare 204 | baseline reachability URL |
| `test.main_echo` | `https://ipinfo.io/json` | exit-IP echo service |
| `interval_hours` | `12` | cycle interval for `run` |
| `registry_keep_days` | `30` | registry entries untested for this long are pruned |
| `registry_max_fails` | `100` | registry entries with this many consecutive failures are pruned |
| `artifact_history` | `20` | previous artifacts kept as `<collection>.<stamp>.json` (0 = off) |
| `formats` | see example | User-Agent substring → output format routing |
| `geo_api` | `http://ip-api.com/batch` | IP geolocation endpoint (swap for your own) |

## Serving

`GET /share/col/<name>` (also `/share/sub/<name>`, `/share/<name>`) returns the artifact:

| Format | Content |
|---|---|
| `json` | array of proxy objects |
| `b64` | base64 of a newline-joined share-link list |
| `clash` | mihomo/Clash YAML profile |
| `singbox` | sing-box JSON profile |

The format comes from `?target=` first, then from the User-Agent map in `formats`.
`GET /health` returns `ok`.

Log verbosity: `SUBD_LOG=error|warn|info|debug` (default `info`).

## Data directory

| File | Content |
|---|---|
| `pool.json` | all unique TLS nodes from the sources |
| `registry.json` | every node ever seen + history (mode 600: contains credentials) |
| `<collection>.json` | the published artifact |
| `report.json` | counters of the last sweep |

## Docker

```sh
docker compose up -d --build
```

The compose file mounts `./data`, `./config.json`, `./token` and the host Xray binary.

## Security notes

- Public free nodes can see your traffic. The TLS-only policy removes the crudest holes,
  but a public node is never as private as your own server.
- `registry.json` contains UUIDs and passwords of every seen node; it is written with
  mode 600. Never commit it.
- `config.json`, `token` and `data/` are git-ignored on purpose.

## License

MIT

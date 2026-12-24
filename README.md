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
- **Minimal by design.** Six dependencies (`serde`, `serde_json`, `ureq`, `base64`,
  `ctrlc`, `yaml_serde`), no async runtime, no database. The binary does one job.
- **Verified, not guessed.** A node is published only if it answers through Xray to at least
  one real service (YouTube, Telegram, Discord, ...).
- **Nothing is forgotten.** A node that disappears from its source but still works is kept
  alive through the local registry.

## Features

- fetches any number of subscription sources (plain or base64 link lists, JSON
  proxy lists, Clash/mihomo YAML profiles, sing-box JSON configs);
- parses `vless`, `vmess`, `trojan`, `ss`, `hysteria2`, `tuic`, `anytls` share links;
- policy: TLS/Reality only, `skip-cert-verify` nodes rejected (Reality verifies with its
  own key, not a certificate), dedup by identity (protocol + credentials @ `server:port`);
- active verification: TCP pre-check, then Xray probes for 11 service groups
  (YouTube, Google, Telegram, Meta, Discord, X, TikTok, AI, Media, Games, GitHub);
- persistent registry with wins/fails, working services, latency and country cache;
- publishes names like `🇸🇪→🇳🇱 | YouTube, Telegram` (entry flag → exit flag, working services);
- serves the artifact as **JSON proxies, base64 links, Clash/mihomo YAML or sing-box JSON**,
  selected per client by User-Agent or `?target=`;
- guards: a failed or collapsed sweep never overwrites the previous artifact
  (the >70% drop guard applies once the previous artifact had 20 nodes);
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
./target/release/subd status config.json     # last sweep, registry and artifact summary
./target/release/subd history config.json    # published artifact history
./target/release/subd rollback <collection> <stamp> config.json  # restore one of them
./target/release/subd export clash data/all-open-whitelist.json > profile.yaml
./target/release/subd bench config.json      # per-phase timings on the current pool
./target/release/subd nodes config.json      # registry view: why a node is not in the subscription
./target/release/subd backup config.json     # data dir -> data/backups/subd-backup-<stamp>/
./target/release/subd backups config.json    # list them (backup-rm <name> deletes one)
./target/release/subd restore <backup-dir> config.json  # stop the service first
```

A running `check`, `serve` or `run` stops on SIGINT/SIGTERM/SIGHUP (Ctrl-C,
`systemctl stop`, `docker stop`, a closed terminal on Unix): the sweep stops
between probes, finished results are kept and the registry is saved. On
Windows a console close is only best effort - the OS ends the process after a
short cleanup window - so Ctrl-C or a service stop is the reliable way.

## Install

| Where | How |
|---|---|
| Docker | `docker compose up -d --build`; published multi-arch image: `mlnekit/subd:1.1.0` (linux/amd64, linux/arm64) |
| Any OS with Rust | `cargo install --path .` |
| Linux | systemd unit: `deploy/subd.service` |
| macOS | `cargo install --path .`, run it as a launchd daemon (`deploy/dev.mlnekit.subd.plist`) |
| Windows | NSSM service recipe: `deploy/README.md` |
| Android | Termux recipe: `docs/TERMUX.md` (serves to `127.0.0.1` for the VPN client) |
| Package managers | `packaging/`: deb, rpm, AUR, Homebrew, Nix, Guix, winget, Scoop, OpenWrt |

Supported targets: `x86_64`/`aarch64` on Linux, macOS, Windows; `arm64` on
Android. CI builds natively on Linux (`x86_64`, `arm64`) and Windows; macOS and
Android are built manually (see `docs/TERMUX.md` and `ui/README.md`).

## Configuration (`config.json`)

| Key | Default | Meaning |
|---|---|---|
| `sources` | required | list of `{ "name", "url" }` subscription sources |
| `data_dir` | `data` | where the pool, registry and artifacts live |
| `listen` | `127.0.0.1:18081` | HTTP listen address for `serve`/`run` |
| `collection` | `all-open-whitelist` | artifact name (served at `/share/col/<name>`) |
| `collections` | `[]` | several artifacts at once: `[{ "name", "tags", "sources" }]`; when empty, `collection` is the single one |
| `token_file` | `null` | file with the share token; if set, `?token=` must match |
| `services` | 11 groups | list of `{ "name", "url" }` services to probe |
| `test.workers` | `8` | parallel Xray probes |
| `test.max_nodes` | `0` | probe at most N reachable nodes per sweep through Xray, highest retest priority first (`0` = unlimited; with a small cap lower priorities wait) |
| `test.timeout_sec` | `4` | per-request timeout |
| `test.xray_bin` | `xray` | Xray binary used for probing (Xray-core 25.10.15 or newer) |
| `test.check_url` | Cloudflare 204 | baseline reachability URL |
| `test.main_echo` | `https://ipinfo.io/json` | exit-IP echo service |
| `interval_hours` | `12` | cycle interval for `run` |
| `registry_keep_days` | `30` | registry entries untested for this long are pruned (0 = never) |
| `registry_max_fails` | `100` | registry entries with this many consecutive failures are pruned (0 = never) |
| `artifact_history` | `20` | previous artifacts kept as `<collection>.<stamp>.json` (0 = off) |
| `backup_keep` | `0` | backups kept in the backups dir (or the custom backup dir) after a backup, oldest valid ones deleted (0 = keep all) |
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
`GET /health` returns `ok`. `GET /metrics` returns Prometheus text (pool/up
counts, sweep ok, per-service and per-collection counts, registry entries, sweep
duration and timestamp, per-source yields).
`GET /` is a small HTML index of the collections (behind the token when one is
configured). Artifact responses carry `ETag`; a client that sends it back in
`If-None-Match` gets `304 Not Modified`.

Log verbosity: `SUBD_LOG=error|warn|info|debug` (default `info`).

## Data directory

| File | Content |
|---|---|
| `pool.json` | all unique TLS nodes from the sources |
| `sources.json` | per-source parsed/failed counters and pool size, written by `build` |
| `registry.json` | every node ever seen + history (mode 600: contains credentials) |
| `registry.json.bak` | the previous registry, kept before every save (mode 600) |
| `<collection>.json` | the published artifact |
| `<collection>.<stamp>.json` | artifact history (up to `artifact_history`) |
| `report.json` | counters and outcome (`ok`, `error`, `collections_kept`) of the last sweep |
| `backups/` | timestamped backups from `subd backup` and before every restore (pruned only when `backup_keep` is set) |
| `subd.lock` | OS lock held by a running write operation (build, sweep, rollback, restore; `backup` takes it shared); released on exit - do not delete it manually |

`subd backup`/`subd restore` are offline operations: stop the service first.
A backup takes a shared lock, so a running sweep cannot mix moments; if a writer
already holds the lock it falls back to a best-effort per-file snapshot (with a
warning).

## Troubleshooting

`subd validate config.json` checks the config, token file, data directory,
listen address and registry before you start anything. Common failures:

| Symptom | Cause | Fix |
|---|---|---|
| `serve`/`run` exits 1 with `token_file ...` | `token_file` is set but the file is missing, unreadable or empty | create the file with the token, or set `token_file` to `null`; the service refuses to start instead of serving without auth |
| `cannot listen on <addr>: ...` | the address is busy or invalid | stop the other process or change `listen` |
| `corrupt registry <path>: ...` | `registry.json` is not valid JSON | back it up, inspect or fix it; `check` refuses to overwrite it with an empty registry |
| `cannot read <path>/pool.json` | no pool yet | run `subd build` first |
| `no working nodes - keeping previous artifacts` | every probe failed | check sources, `test.xray_bin` and connectivity; the previous artifact stays |
| `collection <name> shrank X -> Y - kept previous` | more than 70% of the nodes failed | inspect `report.json` and the log; delete the artifact only if the drop is real |
| the artifact never changes after a real drop | the shrink guard keeps the previous set (stale beats empty) | delete or move the artifact to accept the new set; history keeps it |
| `xray binary not found` in the log | Xray is not on PATH | set `test.xray_bin` |
| `xray X.Y.Z is too old: 25.10.15 or newer is required` | the Xray binary predates the flat outbound settings (the old nested form was removed in 26.12.22) | update the Xray binary |
| a Clash YAML source yields 0 nodes | the profile uses anchors/aliases (refused: alias expansion is a memory DoS) or has no `proxies:` list | remove the anchors or use a link list |
| GUI shows `cannot listen` / `already running` | port busy / engine still finishing the sweep | wait for the sweep or change `listen` |

`SUBD_LOG=debug` prints per-source yields and more. A 404 from `/share/...`
means an unknown collection name or a wrong/missing token; `/health` and
`/metrics` never need a token.

## Docker

```sh
docker compose up -d --build
```

The compose file mounts `./data`, `./config.json`, `./token` and the host Xray
binary. Inside the container `listen` must bind all interfaces and use the port
compose publishes, and `data_dir` should point at the mounted volume, e.g.
`"listen": "0.0.0.0:18081"`, `"data_dir": "/data"`; the subscription is then at
`http://127.0.0.1:13002/share/col/<name>`.

The image runs as root by default so existing data directories keep working.
The binary needs no privileges: set `user: "1000:1000"` in compose (a user that
owns `./data`) to run it unprivileged.

## Security notes

- Public free nodes can see your traffic. The TLS-only policy removes the crudest holes,
  but a public node is never as private as your own server.
- `registry.json` contains UUIDs and passwords of every seen node; it is written with
  mode 600. Never commit it.
- `config.json`, `token` and `data/` are git-ignored on purpose.

## License

MIT

# Roadmap

Development plan for `subd`. Items are grounded in observed needs, not ideas:
each one names the problem it solves. Order inside a milestone is the order we
would do them.

## Principles

- **Self-hosted first.** Nothing requires a cloud account; every feature works
  on one machine with a folder of files.
- **Small surface.** A feature earns its place by a real failure or a real
  user need. No speculative abstractions.
- **Reversible decisions.** Data formats are versioned; new HTTP routes are
  additive; migrations move forward.
- **Verified, not claimed.** Every milestone item ships with a test or a
  reproducible check.

## v0.1 - foundation (done)

- single binary `build` / `check` / `serve` / `run`;
- parser for vless, vmess, trojan, ss, hysteria2, tuic, anytls (plain + base64);
- policy: TLS/Reality only, no `skip-cert-verify` (Reality verifies with its own key), dedup by identity;
- active verification through Xray against 11 service groups;
- persistent registry with memory of vanished nodes;
- formatted names (`🇸🇪→🇳🇱 | YouTube, Telegram`);
- 4 output formats negotiated by UA or `?target=`;
- guards against empty/collapsed sweeps; bounded DNS;
- Docker image and compose, MIT license, CI, unit tests.

## v0.2 - durability (done in 0.2.0)

- [x] **Atomic artifact write** - `std::fs::write` could leave a half file if the box
  died mid-write; now `tmp` + `rename` (`fsutil::write_atomic`) for the artifact,
  the pool, the report and the registry.
- [x] **Registry schema marker** - `_schema` field in `registry.json`, migration
  hook in `Registry::load`, tests with an old-format fixture.
- [x] **Registry pruning** - entries are dropped after `registry_max_fails`
  consecutive failures or `registry_keep_days` without a test; both configurable.
- [x] **Graceful shutdown** - SIGINT/SIGTERM (via `ctrlc`) stop the cycle loop,
  including the wait between cycles.
- [x] **Logging** - a tiny leveled logger (`SUBD_LOG=error|warn|info|debug`).
- [x] **`subd validate`** - parses the config, checks paths, token permissions and
  the xray binary, prints the effective settings, exit 0/1.

## v0.3 - observability and operations (done in 0.3.0)

- [x] **`/metrics`** - Prometheus text format: pool size, up, per-service counts,
  sweep duration, last sweep timestamp, source yields. Cheap and matches the
  existing monitoring stack around it.
- [x] **Source health in `report.json`** - per source: parsed, unique-contributed,
  failed. Answers "which source went silent".
- [x] **`subd status`** - last report + registry summary for a human.
- [x] **Artifact history** - keep the last N artifacts (`<name>.<timestamp>.json`)
  so a bad publish can be inspected/rolled back.
- [x] **systemd unit example** and a non-Docker deployment in the README.
- **Windows service mode** - `subd service install|uninstall|run` (native via the
  `windows-service` crate, or NSSM documented as the zero-code alternative):
  the service runs `subd run`, so any proxy client can point at
  `http://127.0.0.1:<port>/share/col/<name>` and always get a fresh, verified
  list refreshed on schedule. Same binary, `#[cfg(windows)]` module only -
  no separate repository unless a GUI/installer appears.

## v0.4 - compatibility

- More client formats, only when a real client needs them (e.g. Surge/Loon/QX
  syntax are fully different languages - not before someone actually uses them).
- sing-box: full transport coverage as sing-box gains them (xhttp, httpupgrade
  and the unmodelled h2/`http` options are not expressible today - nodes are
  skipped, never downgraded). Clash output maps `httpupgrade` to mihomo's
  `network: ws` + `ws-opts.v2ray-http-upgrade`.
- [x] Per-source tags and multiple collections (one process, several artifacts).
- [x] Subscription formats as *inputs*: JSON proxy lists (a bare array in the
  Sub-Store schema, or a Clash-style `{"proxies": [...]}` object), Clash/mihomo
  YAML profiles (`proxies:` list), and sing-box JSON configs (`outbounds`).
  Clash YAML uses `yaml_serde` - the maintained serde_yaml by the YAML
  organization; the pure-Rust alternative would pull ~14 crates.
- [x] **Android, on-device use**: document running `subd` under Termux so a phone
  can serve `http://127.0.0.1:18081/...` to its own VPN client (no server
  needed). Recipe: [TERMUX.md](TERMUX.md).

## Platforms and packaging

One portable codebase (no arch-specific code); the platform work is the service
wrapper, packaging and the build matrix. External dependencies (Xray, curl)
exist for all of these targets.

| OS | amd64 | arm64 | "standalone app" | "as a package" |
|---|---|---|---|---|
| Linux | yes | yes | systemd unit (`deploy/`) | Docker image, `cargo install`, `.deb` (`cargo deb`) / `.rpm` (`packaging/rpm`) manifests |
| macOS | yes (Intel) | yes (Apple Silicon) | launchd plist (`deploy/`) | Homebrew formula (`packaging/homebrew/`), `cargo install` |
| Windows | yes | yes (ARM) | NSSM service (`deploy/`), later native `subd service` | zip + `cargo install`, winget/choco (planned) |
| Android | - | arm64 | Termux recipe ([TERMUX.md](TERMUX.md)) | APK via the separate `subd-android` app project |
| OpenWrt | builds with the SDK (x86_64) | builds (armsr/armv8 and armv7) | procd init script | `.apk` on snapshots, `.ipk` on 24.10 and older (OpenWrt SDK); mips_24kc built via nightly `-Z build-std` (binary not executed: no mips emulation available) |

OpenWrt is a small Linux (musl, procd, opkg) rather than a separate platform.
Planned work: musl builds (`x86_64`/`aarch64`/`armv7-unknown-linux-musleabihf`),
a procd init script, and an `.ipk` depending on `xray-core`, `curl` and
`ca-bundle`. Small storage/RAM makes the sweep limits (`test.workers`,
`interval_hours`) and registry pruning matter more there.

Cross checks in CI (`cargo check --target ...`) are not part of the regular
matrix: CI builds natively on Linux (`x86_64`, `arm64`) and Windows, and macOS
is best effort. Docker images are built multi-arch (`linux/amd64`,
`linux/arm64`) with `docker buildx`.

## Companion apps (separate repositories)

A client application is a different product from the service; the repo split
rule is: same repo while it is a module, new repo once it is an app.

- **Android app** (`subd-android`): not a VPN server and not a VPN client - a
  local subscription provider. Embeds the subd core (Rust via JNI/UniFFI),
  runs a foreground service with a local HTTP endpoint on `127.0.0.1:18081`,
  refreshes the pool every N hours (WorkManager/AlarmManager + Doze caveats),
  has a small UI to manage source URLs. Any VPN client (Happ, Exclave,
  v2rayNG, ...) imports the local link as its subscription. Needs an arm64
  Xray binary (or the core as a library) for probing and careful battery work.
- **Windows tray/installer**: only if the NSSM service recipe is not enough.

## v0.5 - performance

Measured, not assumed:

- [x] incremental checks - retest priorities: never-tested > alive > failing recently >
  long-since-dead (retested at most once a day); keeps the 2-core box free while staying fresh;
- [x] DNS cache for the entry country lookup (process-wide, bounded resolve);
- [x] benchmark harness: `subd bench [config]` measures parse/format/check-local/naming
  on the real pool (release: 25/29/89/46/31/2.8 ms for 6183 nodes);
- only if measurements justify it: an async resolver or a tokio feature.

## v1.0 - contract freeze (done in 1.0.0)

- [x] Data formats frozen with migrations and a compatibility test (`tests/fixtures/`);
- [x] HTTP API documented as stable (ARCHITECTURE, compatibility promise);
- [x] packaging: `cargo install subd`, multi-arch Docker build documented (amd64/arm64),
  `rust-toolchain.toml`; published multi-arch image `mlnekit/subd:1.0.0`;
- [x] complete documentation pass (README, ARCHITECTURE, DESIGN in sync).

## v1.1 - hardening and operations (done in 1.1.0)

- [x] probes work with the current Xray-core (25.10.15 or newer: flat outbound
  settings, the transports current Xray still has, a per-probe SOCKS password);
- [x] operations: `subd backups`/`backup-rm`, pre-restore snapshots, backup
  retention (`backup_keep`), artifact history and backups in the GUI,
  `subd nodes` registry view;
- [x] safe stops: SIGTERM/SIGHUP, `serve`, detached probe children, the
  packaged service drains an in-flight probe;
- [x] Clash/mihomo and sing-box fidelity checked with the real clients, the
  probe configs checked with the real Xray;
- [x] release tooling: CLI archives attached on tags, packaging manifests
  aligned, [RELEASING.md](RELEASING.md) checklist.

## Explicit non-goals

- a web UI - the config file is the UI;
- a database - files are enough at this scale;
- implementing proxy protocols ourselves - Xray is the engine;
- multi-tenant hosting - one deployment, one pool.

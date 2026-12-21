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
- policy: TLS/Reality only, no `skip-cert-verify`, dedup by identity;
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

## v0.3 - observability and operations

- [x] **`/metrics`** - Prometheus text format: pool size, up, per-service counts,
  sweep duration, last sweep timestamp, source yields. Cheap and matches the
  existing monitoring stack around it.
- **Source health in `report.json`** - per source: parsed, unique-contributed,
  failed. Answers "which source went silent".
- **`subd status`** - last report + registry summary for a human.
- **Artifact history** - keep the last N artifacts (`<name>.<timestamp>.json`)
  so a bad publish can be inspected/rolled back.
- **systemd unit example** and a non-Docker deployment in the README.
- **Windows service mode** - `subd service install|uninstall|run` (native via the
  `windows-service` crate, or NSSM documented as the zero-code alternative):
  the service runs `subd run`, so any proxy client can point at
  `http://127.0.0.1:<port>/share/col/<name>` and always get a fresh, verified
  list refreshed on schedule. Same binary, `#[cfg(windows)]` module only -
  no separate repository unless a GUI/installer appears.

## v0.4 - compatibility

- More client formats, only when a real client needs them (e.g. Surge/Loon/QX
  syntax are fully different languages - not before someone actually uses them).
- sing-box: full transport coverage as sing-box gains them (xhttp today is not
  expressible - nodes are skipped, never downgraded).
- Per-source tags and multiple collections (one process, several artifacts).
- Subscription formats as *inputs*: Clash YAML and JSON proxy lists (today only
  link lists appear in the sources).

## v0.5 - performance

Measured, not assumed:

- incremental checks - retest priorities: never-tested > failing recently >
  long-since-dead; keeps the 2-core box free while staying fresh;
- DNS cache for the entry country lookup (already bounded, still repeated);
- benchmark harness (`cargo bench` or a `--bench` flag) for parse/format/check
  phases;
- only if measurements justify it: an async resolver or a tokio feature.

## v1.0 - contract freeze

- Data formats frozen with full migrations and a compatibility test;
- HTTP API documented as stable;
- packaging: `cargo install subd`, multi-arch Docker images (amd64/arm64),
  reproducible build notes (pinned toolchain via `rust-toolchain.toml`);
- complete documentation pass (README, ARCHITECTURE, DESIGN in sync).

## Explicit non-goals

- a web UI - the config file is the UI;
- a database - files are enough at this scale;
- implementing proxy protocols ourselves - Xray is the engine;
- multi-tenant hosting - one deployment, one pool.

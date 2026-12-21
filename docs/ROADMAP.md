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

## v0.2 - durability

The current gaps that can lose data or make debugging blind:

1. **Atomic artifact write** - `std::fs::write` can leave a half file if the box
   dies mid-write; use `tmp` + `rename` like the registry.
2. **Registry schema marker** - `_schema` field in `registry.json`, migration
   hook in `Registry::load`, a test with an old-format fixture.
3. **Registry pruning** - the file grows forever (5 MB after a week of a few
   thousand nodes). Policy: drop entries dead for N days with fails > M, keep
   alive ones; configurable, bounded size.
4. **Graceful shutdown** - SIGTERM should stop the cycle loop and the server
   (docker stop currently kills mid-sweep; registry is safe, but the sweep is lost).
5. **Logging** - a tiny leveled logger (`RUST_LOG`-style `error/warn/info/debug`)
   instead of ad-hoc `println`, one line per stage with counters.
6. **`subd validate`** - parse the config, check paths and permissions, print the
   effective settings, exit 0/1.

## v0.3 - observability and operations

- **`/metrics`** - Prometheus text format: pool size, up, per-service counts,
  sweep duration, last sweep timestamp, source yields. Cheap and matches the
  existing monitoring stack around it.
- **Source health in `report.json`** - per source: parsed, unique-contributed,
  failed. Answers "which source went silent".
- **`subd status`** - last report + registry summary for a human.
- **Artifact history** - keep the last N artifacts (`<name>.<timestamp>.json`)
  so a bad publish can be inspected/rolled back.
- **systemd unit example** and a non-Docker deployment in the README.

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

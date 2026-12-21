# Architecture

What `subd` is made of, what it promises and what it deliberately does not do.
Decisions and their rationale live in [DESIGN.md](DESIGN.md); this document is the
contract.

## System context

```
 ┌────────────┐   fetch    ┌──────────┐   verify    ┌───────────┐  serve   ┌─────────┐
 │  sources   │──────────► │   pool   │───────────► │  artifact │────────► │ clients │
 │ (25+ URLs) │            │ (JSON)   │             │ (JSON)    │          │ (UA)    │
 └────────────┘            └──────────┘             └───────────┘          └─────────┘
                                 ▲                       │
                                 │     registry (memory) │
                                 └───────────────────────┘
```

Stages are separate commands (`build`, `check`, `serve`) and `run` composes them
in one process on an interval. Each stage only communicates through the data
directory, so every stage can be inspected, replayed or replaced on its own.

## Modules (`src/`)

| Module | Responsibility | Public surface |
|---|---|---|
| `model.rs` | normalized proxy representation | `Proxy`, `RealityOpts`, `WsOpts`, `GrpcOpts`, `XhttpOpts`, `Proxy::ident`, `Proxy::is_secure`, `Proxy::is_udp` |
| `parse.rs` | share links → `Proxy` | `parse_link(&str) -> Option<Proxy>`, `parse_source(&str) -> Vec<Proxy>`, `b64_encode`, `b64_decode` |
| `format.rs` | `Proxy` → client formats | `link`, `to_links`, `to_b64`, `to_clash`, `to_singbox` |
| `registry.rs` | persistent memory | `Registry::{load, save}`, `Entry` |
| `xray.rs` | Xray outbound + probing | `outbound`, `config`, `test_node`, `tcp_open`, `resolve_ip` |
| `check.rs` | sweep orchestration | `check`, `parallel_map`, `display_name`, `flag`, `now_iso` |
| `server.rs` | HTTP serving | `serve`, `ServerCfg` |
| `main.rs` | config, CLI, scheduler | `Config`, `build`, `run` |

Rules for future modules:
- a module owns one concern and exposes functions, not side effects at import;
- cross-module coupling goes through `model::Proxy` (the shared vocabulary);
- network access stays in `xray.rs` (probing) and `main.rs` (source fetching);
- `check.rs` orchestrates, it never parses or formats.

## Data contracts

Everything that survives a restart is a contract. Changes need a schema version
and a migration (see *Versioning*).

### `Proxy` (the shared vocabulary)

Fields: `type, server, port, name?, uuid?, password?, cipher?, network?, tls,
sni?, alpn[], client-fingerprint?, skip-cert-verify, reality-opts?,
ws-opts?, grpc-opts?, xhttp-opts?, flow?, alterId?`.

The JSON shape is intentionally compatible with the Sub-Store proxy schema, so
artifacts remain consumable by existing tooling. Unknown fields are ignored on
read (forward compatible).

- identity = `uuid|password @ server : port` (used for dedup and the registry);
- policy (`Proxy::is_secure`): TLS/Reality only, `skip-cert-verify` rejected,
  hysteria2/tuic/anytls are TLS by nature.

### Data directory (`data_dir`)

| File | Written by | Contents | Sensitivity |
|---|---|---|---|
| `pool.json` | `build` | `[Proxy]`, unique TLS nodes | credentials of public nodes |
| `sources.json` | `build` | per-source parsed/failed counters + pool size | public |
| `registry.json` | `check` | map `ident -> Entry` + `_geo` + `_schema` | **credentials, mode 600** |
| `<collection>.json` | `check` | `[Proxy]` with display names, published | public artifact |
| `report.json` | `check` | counters of the last sweep | public |

`registry.json` entries keep: `proxy`, `first`, `last_seen`, `last_test`,
`wins`, `fails`, `services`, `latency`, `routing.main_exit`.

Write rules: every state file (registry, artifact, pool, report) is written
atomically (`tmp` + `rename` via `fsutil::write_atomic`); the registry and token
files get mode 600 on unix.

### HTTP API

| Route | Response |
|---|---|
| `GET /health` | `ok` |
| `GET /metrics` | Prometheus text: pool/up nodes, per-service counts, sweep duration and timestamp, per-source yields |
| `GET /share/col/<name>` | artifact in the negotiated format |
| `GET /share/sub/<name>` | same |
| `GET /share/<name>` | same |

Format negotiation: `?target=json|b64|clash|singbox` (aliases normalized),
otherwise the first `formats` entry (map key order) whose UA substring matches,
otherwise `b64`. `token_file`, when configured, makes `?token=` mandatory (exact
string compare, mismatch answers 404 - the same as an unknown name).

**Compatibility promise:** the public URL shape `/share/col/<name>?token=…` is the
contract with clients. It must keep working across versions; new formats and
aliases are additive.

## Protocol support matrix

| Type | Parsed | Xray probe | JSON/b64 | Clash YAML | sing-box |
|---|---|---|---|---|---|
| vless | yes | yes (tcp/ws/grpc/xhttp, tls/reality) | yes | yes | yes, except xhttp |
| vmess | yes | yes | yes | yes | yes |
| trojan | yes | yes | yes | yes | yes |
| ss | yes | yes | yes | yes | yes |
| hysteria2 | yes | yes | yes | yes | yes |
| tuic | yes | best effort (Xray support) | yes | yes | yes |
| anytls | yes | best effort (Xray support) | yes | yes | yes |

"best effort" means: if Xray cannot run it, the probe fails and the node is not
published - never an error to the user. Everything else (socks/http/ssr/hysteria
v1, ...) is dropped at parse time.

## Invariants

1. Only fully verified nodes are published (baseline 204 + at least one service).
2. A sweep never publishes an empty list or one that shrank by more than 70%.
3. Nodes with `skip-cert-verify` are never tested or published.
4. The registry is the only mutable state and is written atomically with 600.
5. Serving never blocks on checking: the server reads the artifact file.
6. No telemetry, no external calls except the configured sources and geo API.

## Concurrency model

- source fetching: sequential per source (8 s class timeouts inside Sub-Store are gone);
- TCP pre-check: `parallel_map` over threads (64);
- Xray probes: `parallel_map` with `test.workers` (8), one Xray process per node,
  curl children in short parallel batches;
- serving: thread per connection (low volume);
- scheduler: one thread runs cycles, one thread serves.

2-core box: peak concurrency is bounded so the machine's other services
(the VPN panel) keep their share of CPU.

## Failure modes

| Failure | Behavior |
|---|---|
| a source is down | counted as 0 nodes; the rest continue (no exception) |
| all sources down | preview fails -> previous artifact kept, exit 1 |
| no working node | previous artifact kept, exit 1 |
| artifact collapsed | previous artifact kept, exit 1 |
| Xray binary missing | node skipped (probe fails) |
| dead domain DNS | bounded resolve (3 s), node treated as unreachable |
| client asks unknown format | falls back to `b64` |
| wrong/missing token | 404 |

## Extensibility points

- `config.sources` - add/remove pools;
- `config.services` - probe groups;
- `config.formats` - UA routing without recompiling;
- `config.geo_api` - swap the geolocation endpoint (e.g. self-hosted);
- `parse::parse_link` - new schemes;
- `format` - new client formats.

## Versioning and migration policy

- SemVer for the binary. Until 1.0 the *data formats* may change; every
  incompatible change ships with a migration path.
- On-disk formats carry a schema marker (`_schema` in `registry.json`, planned);
  `Registry::load` accepts older layouts and upgrades in memory.
- The artifact stays Sub-Store-compatible JSON - that is the client contract,
  not our internal choice.
- HTTP routes are additive-only.

## Security model

- Nodes are untrusted third parties: traffic through them is visible to their
  operator. The README states this; the policy only removes the crudest holes.
- Secrets at rest: `registry.json` (600), `token` (600) - both outside git.
- The share token is read from a file at runtime and never logged.
- Nothing in the repo contains credentials; `config.json` is ignored by design.

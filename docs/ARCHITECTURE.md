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
| `parse.rs` | share links, link lists, JSON/Clash YAML/sing-box proxy lists → `Proxy` | `parse_link(&str) -> Option<Proxy>`, `parse_source(&str) -> Vec<Proxy>`, `b64_encode`, `b64_decode` |
| `format.rs` | `Proxy` → client formats | `link`, `to_links`, `to_b64`, `to_clash`, `to_singbox` |
| `registry.rs` | persistent memory | `Registry::{load, save, unparsed_keys}`, `Entry` |
| `xray.rs` | Xray outbound + probing | `outbound`, `config`, `test_node`, `tcp_open`, `resolve_ip` |
| `check.rs` | sweep orchestration | `check`, `check_stoppable` (returns `Sweep::{Published,Stopped}`), `parallel_map`, `parallel_map_slots`, `display_name`, `flag`, `now_iso`, `history_files`, `save_history`, `prune_history`, `publish_verdict`, `unique_names` |
| `server.rs` | HTTP serving | `serve`, `ServerCfg` |
| `backup.rs` | state backup/restore with a verified manifest | `create`, `snapshot`, `restore`, `list`, `resolve`, `remove`, `prune_backups` |
| `lock.rs` | one writer at a time across processes (`<data_dir>/subd.lock`) | `DataLock::acquire`, `LOCK_NAME` |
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
ws-opts?, grpc-opts?, xhttp-opts?, http-opts?, flow?, alterId?`.

The JSON shape is intentionally compatible with the Sub-Store proxy schema, so
artifacts remain consumable by existing tooling. Unknown fields are ignored on
read (forward compatible). On import, mihomo's `h2-opts` is merged into
`http-opts` (by `network` when a proxy carries both), and `path`/`host` accept a
list (mihomo writes lists there, as well as the vhost in
`http-opts.headers.Host`); the first value is kept. mihomo's `http` transport
(HTTP/1.1 masking) is imported from Clash profiles (YAML or the
`{"proxies": ...}` JSON form) as `network: http1`, not as h2; a bare JSON proxy
array keeps `http` = h2 because it may be one of our own artifacts. Current
Xray removed its HTTP transport, so `http1` and h2 nodes are not probed (and
are not counted as failures); the outputs still express h2 (Clash, sing-box
and links), only `http1` has no URL form. `http-opts.method` and `headers` are kept verbatim for a faithful Clash
round trip (the raw header map stays JSON, and a list-valued path keeps only its
first value).

- identity = `kind:credentials@server:port` (used for dedup and the registry;
  shadowsocks carries its cipher, tuic both uuid and password, the other kinds
  one credential) - metadata a source may omit (transport, TLS, SNI) is not part
  of it and is merged instead;
- policy (`Proxy::is_secure`): TLS/Reality only, `skip-cert-verify` rejected -
  except next to Reality, which verifies the server with its own key and not a
  certificate; hysteria2/tuic/anytls are TLS by nature.

### Data directory (`data_dir`)

| File | Written by | Contents | Sensitivity |
|---|---|---|---|
| `pool.json` | `build` | `[Proxy]`, unique TLS nodes | credentials of public nodes |
| `sources.json` | `build` | per-source parsed/failed counters + pool size | public |
| `registry.json` | `check` | map `ident -> Entry` + `_geo` + `_schema` | **credentials, mode 600** |
| `registry.json.bak` | `check` | previous registry, kept before every save | **credentials, mode 600** |
| `<collection>.json` | `check`, `rollback` | `[Proxy]` with display names, published | public artifact |
| `report.json` | `check` | counters and outcome (`ok`, `error`, `collections_kept`) of the last sweep; a failed early sweep keeps the counters and only updates the outcome | public |

`registry.json` entries keep: `proxy`, `first`, `last_seen`, `last_test`,
`wins`, `fails`, `services`, `latency`, `routing.main_exit`.

Write rules: every state file (registry, artifact, pool, report) is written
atomically (`tmp` + `rename` via `fsutil::write_atomic`); the registry gets mode
600 on unix (the token file is the operator's: `validate` reports a mode open to
other users, the service warns). State writers are serialized across processes with
an OS lock on `<data_dir>/subd.lock` (`lock.rs`): a second sweep, rollback or
restore fails with `another subd process ...` instead of interleaving. Readers
(`serve`) do not lock; a backup takes a shared lock and falls back to a
best-effort copy with a warning when a writer holds the lock. Never delete
`subd.lock` while subd runs: on unix that would break the exclusion.

### HTTP API

| Route | Response |
|---|---|
| `GET /` | small HTML index: collection links (only with a valid token when one is configured), `/health`, `/metrics` |
| `GET /health` | `ok` |
| `GET /metrics` | Prometheus text: pool/up nodes, sweep ok, kept collections, per-service and per-collection counts, registry entries, sweep duration and timestamp, per-source yields |
| `GET /share/col/<name>` | artifact in the negotiated format |
| `GET /share/sub/<name>` | same |
| `GET /share/<name>` | same |

Format negotiation: `?target=json|b64|clash|singbox` (aliases normalized),
otherwise the first `formats` entry (map key order) whose UA substring matches,
otherwise `b64`. `token_file`, when configured, makes `?token=` mandatory (exact
string compare, mismatch answers 404 - the same as an unknown name). Only the
configured collection names are served: `registry.json`, `pool.json`, reports
and history files in the data directory are never reachable over HTTP.

Artifact responses carry `ETag` and `Cache-Control: private, no-cache`; a
request with a matching `If-None-Match` gets `304 Not Modified` without a body.

**Compatibility promise:** the public URL shape `/share/col/<name>?token=…` is the
contract with clients. It must keep working across versions; new formats and
aliases are additive.

## Protocol support matrix

| Type | Parsed | Xray probe | JSON/b64 | Clash YAML | sing-box |
|---|---|---|---|---|---|
| vless | yes | yes (tcp/ws/grpc/xhttp; reality only tcp/xhttp/grpc) | yes | yes | yes, except xhttp |
| vmess | yes | yes (tcp/ws/grpc/xhttp) | yes | yes | yes |
| trojan | yes | yes | yes | yes | yes |
| ss | yes | yes | yes | yes | yes |
| hysteria2 | yes | yes | yes | yes | yes |
| tuic | yes | no (skipped: no Xray outbound) | yes | yes | yes |
| anytls | yes | no (skipped: no Xray outbound) | yes | yes | yes |

"skipped" means the sweep drops the node before probing (like http1 and the
removed h2 transport): it is not counted as a failure and gets no registry
entry. A version gate refuses to sweep at all when the Xray binary is older
than 25.10.15 (the flat outbound settings). Everything else (socks/http/ssr/
hysteria v1, ...) is dropped at parse time.

## Invariants

1. Only fully verified nodes are published (baseline 204 + at least one service).
2. A sweep never publishes an empty list, or one that shrank by more than 70%
   of what the configuration can produce (`test.max_nodes`) when the previous
   artifact had at least 20 nodes (below that a small pool must be allowed to
   change).
3. The pool policy rejects `skip-cert-verify` nodes, except Reality ones (they
   verify with their own key, not a certificate). `check` trusts the pool and
   registry it is given.
4. Every state file is written atomically, with mode 600 on unix (they can all
   carry node credentials: the registry holds every seen node, the pool and
   artifacts the proxies). The token file is the operator's.
5. Serving never blocks on checking: the server reads the artifact file.
6. Only configured collection artifacts are served over HTTP; other files in
   the data directory stay private.
7. No telemetry, no external calls except the configured sources and geo API.

## Concurrency model

- source fetching: `parallel_map` with up to 8 workers; each worker fetches and
  parses one source, so a slow source does not stall the others and raw bodies
  are not all held in memory at once;
- TCP pre-check: `parallel_map` over threads (64). A long-dead node
  (priority 3) that fails the pre-check is not marked as tested, so it is
  pre-checked again next sweep; `registry_keep_days` is the intended bound of
  that cost (its entry is pruned once it has not been tested for that long),
  not a per-sweep gate;
- Xray probes: `parallel_map_slots` with `test.workers` (8) - slots, so a stopped worker's `None` cannot shift a result onto another node - one Xray process per node,
  curl children in short parallel batches; `test.max_nodes` can cap the Xray
  probes per sweep (highest retest priority first, applied after the TCP
  pre-check) for weak devices;
- serving: thread per connection, capped at 64 concurrent connections with
  10 s socket timeouts;
- scheduler: one thread runs cycles, one thread serves.

2-core box: peak concurrency is bounded so the machine's other services
(the VPN panel) keep their share of CPU.

## Failure modes

| Failure | Behavior |
|---|---|
| a source is down | counted as 0 nodes; the rest continue (no exception) |
| all sources down | preview fails -> previous artifact kept, exit 1 |
| no working node | previous artifact kept, exit 1 |
| artifact collapsed | previous artifact kept, warning; `subd check` exits 1 when any collection kept its artifact (`run` keeps serving the old one) |
| Xray binary missing (or older than 25.10.15) | the sweep aborts with a clear error, the registry is untouched |
| dead domain DNS | bounded resolve (3 s), node treated as unreachable |
| client asks unknown format | falls back to `b64` |
| wrong/missing token | 404 for `/share/...` (the index answers 200 without the links; `/health` and `/metrics` need no token) |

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
- On-disk formats carry a schema marker (`_schema` in `registry.json`);
  `Registry::load` accepts older layouts and upgrades in memory, and a save
  never downgrades a marker written by a newer version (it would be migrated
  again as if it were old).
- The artifact stays Sub-Store-compatible JSON - that is the client contract,
  not our internal choice.
- HTTP routes are additive-only.

## Security model

- Nodes are untrusted third parties: traffic through them is visible to their
  operator. The README states this; the policy only removes the crudest holes.
- Secrets at rest: `registry.json` (600), `token` (600, the operator's file:
  `validate` reports a mode open to other users, the service only warns) -
  both outside git.
- The share token is read from a file at runtime and never logged.
- Nothing in the repo contains credentials; `config.json` is ignored by design.

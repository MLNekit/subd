# Changelog

All notable changes to this project are documented here.
Format: [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
versioning: [SemVer](https://semver.org/).

## [Unreleased]

### Planned

See [docs/ROADMAP.md](docs/ROADMAP.md).

## [1.1.0] - 2026-12-24

### Added

- `subd nodes [config] [--limit N]`: a read-only registry view (protocol,
  server:port, wins/fails, latency, last test, working services, pool/artifact
  membership, exit IP with country, and the entries a newer version wrote that
  this one cannot parse) that never prints credentials - it answers "why is
  this node not in the subscription?" without opening the registry file.
- `report.json` carries `ok`, `error` and `collections_kept` for the last sweep,
  exposed as the `subd_last_sweep_ok` metric (and each kept collection as
  `subd_collection_kept{collection,reason}`): a green `/health` only means the
  process is up, so weeks of failed sweeps (or of one collection silently
  keeping an old artifact) were invisible to monitoring. A sweep that fails
  before publishing also updates the outcome in the report, keeping the
  previous counters.
- The GUI has an artifact history section: it lists the published snapshots of
  the selected collection and can roll one back (the replaced artifact is kept
  in history, exactly like `subd rollback`). A backups section lists the
  snapshots under `data_dir/backups` (file count, size, invalid ones marked),
  restores or deletes one after confirmation, and can create a new backup -
  saying whether the copy was best effort because a writer held the lock.
- `backup_keep` config: after a backup, keep at most N backups in the backups
  directory and delete the oldest valid ones (0 = keep everything; the GUI
  backup honours it too). Foreign or invalid directories are never deleted.
- a backup entry with a non-UTF-8 name is addressable too: listings show a
  lossy name plus an ASCII `hex:` id, and `backup-rm`/the GUI accept that id (a
  literal `hex:`-looking name is encoded as well, so ids are unambiguous).
- `subd backups [config] [dir]` lists the backups (newest first, invalid ones
  marked) and `subd backup-rm <name> [config] [dir]` deletes one with the same
  containment checks as the GUI. A junction/symlink inside the backups
  directory is listed as an invalid entry and can be deleted too: the link
  itself is removed, never its target.
- `subd backup [config] [dir]` and `subd restore <backup-dir> [config]`: an
  offline backup of the data directory with a hashed manifest, and a verified
  restore that keeps the current state first (so a restore can itself be
  undone). Probe configs and in-flight temp files are never copied, and files
  that exist only in the current state are left alone. A manifest is bounded
  (16 MiB, 10 000 files) and rejected if it names something outside the data
  directory, a Windows device, a duplicate or a non-state file.
- h2/HTTP transport options (`path`, `host`) are modelled (`http-opts`): Clash
  output emits `network: h2` with `h2-opts`, sing-box output the `http`
  transport, links keep the parameters (vmess uses `net: h2`), and
  `h2-opts` / list-valued `path`/`host` from Clash profiles or Sub-Store JSON
  are imported. Older artifacts stay compatible (the field is optional).
  These nodes are now skipped by the probe like `http1`: current Xray removed
  the HTTP transport.
- `test.max_nodes`: probe at most N nodes per sweep (highest retest priority
  first, `0` = unlimited) - useful on routers and phones.
- OpenWrt package (`packaging/openwrt/`): package Makefile, procd init script
  and UCI config; built with the OpenWrt SDK (`x86_64` snapshot verified).
- The GUI edits collections too (`name`, `tags`, `sources` filters); a single
  plain collection is still written as the implicit `collection` key.
- The GUI subscription link and status follow a collection selector when
  several collections are configured.
- sing-box JSON configs as subscription sources (`outbounds` are converted;
  non-proxy outbounds and unexpressible transports are skipped).
- Clash/mihomo YAML profiles as subscription sources (the `proxies:` list;
  multi-document and loose scalar types are handled, documents with anchors or
  aliases are refused because alias expansion is an unbounded memory
  amplification in the YAML parser). One new dependency, `yaml_serde`.
- `GET /` index page listing the configured collections (hidden behind the
  token when one is configured), plus `/health` and `/metrics` links.
- `ETag`/`304 Not Modified` revalidation for served artifacts, with
  `Cache-Control: private, no-cache` (the payload contains node credentials).
- `subd --version`/`-V` and `subd --help`/`-h` (exit 0); an unknown command still
  exits 2 with the usage text.
- JSON proxy lists as subscription sources: a bare array of proxy objects
  (Sub-Store schema, so an artifact can be fed back in) or a Clash-style
  `{"proxies": [...]}` object; entries that do not deserialize are skipped.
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

### Fixed

- the GUI cannot start the engine while a restore or rollback writes the data
  dir (the start used to slip in and the next sweep published over the
  restored state), and a failed `.bak` copy fails the config save with the
  reason instead of silently overwriting the only previous copy.
- the GUI ignores a late config load after a save or a newer load (it used to
  revert every row to an old snapshot, and the next save wrote that back),
  cancels in-flight list refreshes when a load fails, reloads when the config
  path field changes (Save used to write the old config over the new path),
  says why a backup action is refused while another one runs, reports a failed
  clipboard copy, shows the data dir the backend really uses, and asks before
  overwriting a config that changed on disk since it was loaded.
- the GUI history and status lists ignore a late answer for a previously
  selected collection (its stamps stayed clickable and could roll back the
  newly selected one - the stamps are the same across collections), and status
  refreshes on a collection change.
- the GUI backup actions are serialized: a fast double click could run two
  operations, and the first one finishing re-enabled the buttons while the
  second ran; a new backup is skipped during one.
- the GUI stop button says that the current sweep finishes first instead of
  claiming it is already stopped.
- a config file is read with a 64 MiB cap (CLI and GUI): a huge file at that
  path is a mistake or an attack, not a config.
- making display names unique is linear: the next free suffix is remembered per
  base name instead of rescanning from `#2` (measured: 6000 identical names
  took 3 s per publish, now milliseconds).
- a collection name that differs from a history file only by case
  (`a.2026-12-01T00-00-00z`) is rejected: on Windows/macOS it is the same file
  and the snapshot would be overwritten.
- duplicate collection names (case-insensitive) are refused by `check` and
  `serve` too - they would write one artifact twice - not only by `validate`
  and a reload.
- a kept collection (or a no-op rollback) still applies a lowered
  `artifact_history` limit: the prune used to run only on the branches that
  wrote a new artifact.
- a history snapshot just written is never pruned: after a clock step back or
  a restored backup with future stamps it was the oldest and got deleted,
  making a rollback irreversible. History listings ignore non-file entries and
  `rollback` accepts the ':' stamp form.
- a backup with more state files than the restore cap fails at creation
  instead of being listed invalid forever, and a corrupt artifact over
  256 MiB is refused instead of read into memory.
- `run` exits when its HTTP server thread ends (it used to keep sweeping
  with nothing to query), an error while installing the stop handler is
  logged instead of ignored, and closing the GUI window stops the embedded
  engine and waits (bounded) for the running probe, so the detached
  Xray/curl children are not left behind.
- `report.json` says what it means: `published` is the sum of the per-collection
  candidates (it was the alphabetically first collection), `checked_at` and
  `checked_at_epoch` describe the same instant (the sweep end, not the start),
  `retired_tested` counts retired nodes that were really probed, and `sources`
  carries the age of the sidecar it was read from (`build` writes it).
- the `subd_up_nodes`/`subd_service_nodes` help says what they count (nodes that
  answered before the collection filters and keep guards, not the published
  set).
- `write_atomic` never reuses a leftover temp file (`create_new` + a fresh
  sequence number): a crashed process's file could keep its old mode, or be a
  planted link.
- the packaged systemd service can start: the unit runs `/usr/bin/subd` (where
  every package installs it), the packages create the `subd` user, and deb and
  Arch ship `/etc/subd/config.json` as a config file. The Arch, rpm and Scoop
  manifests were aligned to the release version (they said 0.3.0).
- the Homebrew formula keeps an edited config on upgrade and runs the service
  from `var/subd` (the example config has a relative data_dir).
- docker-compose has a healthcheck, and `scripts/e2e-local.sh` downloads the
  Xray build for the current architecture (and validates the Clash/sing-box
  outputs with the real clients in `scripts/formats-e2e.sh`).
- docs: the macOS UI bundles are built by hand (CI has no macOS runner); tag
  pushes attach portable CLI archives (Linux x86_64/aarch64, Windows x86_64)
  next to the UI installers.
- a collection named like `NUL .json` is rejected on Windows: Win32 drops the
  trailing space of the stem and the artifact silently went to the NUL device.
- `data_dir` is restart-only like `listen`/`token_file`/`formats`: a reload
  keeps the old one, since the running server keeps serving it (the engine
  used to start writing into the new directory).
- `validate` re-reads the config with the same 64 MiB cap as the initial load.
- the registry migration never attaches one entry's raw JSON to another entry.
- xhttp and httpupgrade probe configs put the Host into Xray's `host` field -
  Xray refuses it inside `headers`, so every such node was marked dead
  (verified with the real binary: the old form is rejected for both).
- the Xray version output is drained while waiting (a chatty wrapper could
  block on a full pipe and look absent), the stale probe-file cleanup no longer
  panics on a file named `cfg_.json`, and a plain-text IPv6 exit IP is kept.
- links keep the transport details they used to lose: vmess xhttp
  path/host/mode/extra, tuic/anytls `insecure`, and a plaintext trojan's
  `security=none` (it came back as TLS). Clash output writes the chrome
  fingerprint for a reality node without one, like the probe and sing-box.
- a base64-wrapped source whose decoded body starts with a UTF-8 BOM is parsed
  instead of silently yielding nothing.
- duplicate or empty source names are refused (and a reload keeps the last good
  config): they broke collection filters and unique counts and made `/metrics`
  emit two series with the same labels, which Prometheus rejects.
- reality only exempts a node from the skip-verify policy when it carries a
  public key: an empty reality object authenticated nothing.
- a failed `sources.json` write says that `pool.json` was already updated
  (status/metrics then show the previous source stats).
- `registry_max_fails: 0` no longer wipes the registry on every sweep: 0
  disables the failure rule, like the other 0 settings.
- an artifact that exists but cannot be parsed is an error for a publish: it
  used to silently disable the shrink guard and skip the history rotation
  before overwriting the file (move or delete it to accept a new artifact).
- deduplication prefers a copy Xray can probe over one it cannot: an h2/http
  copy (or reality on an unsupported transport) used to shadow a working
  ws/tcp copy of the same node, which then disappeared from the sweep.
- `run`/`serve` refuse a reloaded config (and warn at startup) whose
  collections would write one artifact twice (duplicate names, compared
  case-insensitively) or whose source/tag filter matches no source.
- a retired registry entry whose stored key is not its identity is not probed
  twice when the same node is in the pool.
- CLI details: a fatal `check` error goes to stderr like `build` (it was on
  stdout with the daemon log), `subd check` exits 1 when a collection kept its
  previous artifact (the report already said `ok: false`), `bench` names a
  corrupt pool instead of claiming there is none, `status` shows no node count
  next to an unreadable registry and reports an unusable token file, `export`/
  `rollback` argument errors exit 2 like the other commands, `nodes` rejects
  unknown flags (they used to replace the config path) and accepts
  `--limit=N`, a non-UTF-8 argument is a clean error instead of a panic, and a
  restore prunes its pre-restore copy with `backup_keep`.
- a slow-reading client can no longer hold a connection slot forever: the
  response write has an absolute deadline (the socket write timeout alone is
  reset by every partial send).
- a `formats` key the server cannot render no longer routes a matching client
  to the base64 fallback (the next matching key is used instead).
- HTTP details: 405 responses carry `Allow: GET, HEAD`, absolute-form request
  targets (a client configured with subd as its proxy) are routed instead of
  404ed, and the index page - which can echo a bearer token in its links - is
  served with `Cache-Control: private, no-cache` and `Vary: User-Agent`.
- the GUI log preview reads only a bounded tail of the file (256 KiB from the
  end) instead of loading it whole: a multi-GB log would exhaust memory for 40
  preview lines.
- the GUI subscription link points at loopback when `listen` is a wildcard
  address (`0.0.0.0`/`::` are bind addresses, not destinations), and the header
  version comes from the app instead of a hardcoded string.
- the GUI renders service names and status cards as text nodes, not HTML: a
  service name from the config could run script in the webview, which can call
  every Tauri command.
- `subd check` stops between probes on Ctrl-C like `run` (finished results are
  kept, no orphaned Xray processes or probe configs with credentials), and the
  probe children (Xray, curl) run in their own process group, so Ctrl-C (not
  Ctrl+Break on Windows) does not kill in-flight probes whose result would be
  recorded as a failure.
- SIGTERM and SIGHUP (`systemd stop`, `docker stop`, a closed terminal) also
  stop `run`/`check` between probes instead of killing the process: the old
  handler only covered SIGINT, so an unhandled SIGTERM took the parent and left
  the probe children behind.
- `subd serve` ends its accept loop on SIGINT/SIGTERM/SIGHUP too: as container
  PID 1 the default SIGTERM disposition is ignored, so `docker stop` used to
  wait out the grace period and SIGKILL it.
- stopping the packaged service lets an in-flight probe finish: `deploy/subd.service`
  sets `KillMode=mixed` (systemd's default control-group SIGTERM also reaches the
  detached probe children) and the OpenWrt init a 30 s procd term timeout
  (procd's default is 5 s).
- a sweep reports whether it published or was stopped (`Sweep`): `subd check`
  exits 130 only when a stop really ended it before publication (it used to
  exit 130 even when a late stop let the sweep publish), an error is logged
  even when a stop raced it, and `run`/the GUI update the served collection
  list from the outcome instead of re-reading the flag.
- a stop is noticed while collecting geo IPs and while waiting for the data
  lock, and `run` starts no new source fetch after a stop (`build_stoppable`;
  the in-flight fetches stay bounded by their 30 s timeout).
- an unreadable current artifact is an error for a publish and for a rollback
  instead of a silent overwrite: the old artifact, its history slot and (for a
  publish) the shrink guard were lost.
- restore reads a backup file only after checking that it is a regular file of
  exactly the recorded size, and never reads more than that: a FIFO or a file
  that grew could hang or exhaust memory before the size check.
- a backup with a state file whose name is not valid UTF-8 is refused instead
  of copying it under a lossy name (two names could collide and the backup
  would not restore).
- a registry file written by a newer version is saved back with its own
  `_schema`, not downgraded (the next version would migrate current data
  again), and `registry.json.bak` is written atomically like the registry.
- a probe no longer records another node's answer (or a failure) as its own
  when its Xray child exits right after the port appeared - a port taken by
  another worker - the attempt is retried with a fresh port instead. Each
  probe's SOCKS inbound also demands a per-probe password, so another worker's
  Xray on the same port cannot answer for it at all.
- the TCP pre-check tries every resolved address: a dual-stack host whose
  first address is unreachable from this machine (IPv6 first on an IPv4-only
  box) no longer skips the node. A lookup that outlived its bounded wait is
  not retried into another resolver thread, and a result delivered just after
  the timeout still clears that state.
- a dead registry entry clears the last success's latency and exit IP: they
  read as current next to the failure count.
- probing works with the current Xray-core (26.12.22), which removed the nested
  outbound settings: the probe config now uses the flat form (`address`, `port`,
  credentials directly in `settings`), `tcp` instead of `raw`, and Xray's own
  field names (vmess `security`, no trojan `flow`). h2/http nodes and
  tuic/anytls are no longer probed (Xray removed the HTTP transport and never
  had those protocols) - they are skipped instead of being recorded as dead,
  and reality is only probed over raw/xhttp/grpc (Xray refuses other
  transports), and the probe no longer sets `allowInsecure` (removed in
  26.12.22; a skip-verify node is excluded by the pool policy anyway). An Xray
  older than 25.10.15 aborts the sweep with a clear error instead of marking
  every node dead (the flat form was added there).
- Clash/mihomo imports keep nodes mihomo itself accepts: a trojan without a
  `tls` key is TLS (mihomo has no such field, and the plaintext policy used to
  drop it), vless/vmess read the SNI from `servername`, and weakly typed values
  (`password: 123456`, `alterId: "0"`, `alpn: h2,http/1.1`, `tls: null`,
  numeric gRPC service names or reality ids) no longer drop the whole node.
- sing-box output: a reality node without an explicit fingerprint gets `utls`
  chrome (sing-box rejects the WHOLE profile with "uTLS is required by reality
  client"), and vmess keeps its source `security` instead of `auto`.
- Clash output skips xhttp for protocols mihomo does not support it on (only
  vless), instead of silently falling back to TCP; vmess links keep the gRPC
  service name and hysteria2/tuic/anytls links the ALPN.
- collection names that collide with internal data files are rejected
  (`manifest`, `cfg_*` probe configs - also removed by the stale cleanup - and
  dot-files): they are never backed up, so such an artifact would silently
  vanish from every backup.
- geo lookups time out after 5 s instead of 30 s: they only decorate names and
  the data lock is held while they run.
- `test.timeout_sec: 0` can no longer hang a probe (and the data lock) forever:
  `curl --max-time 0` disables the timeout (measured against a silent
  listener), so 0 falls back to the default timeout while `validate` still
  reports it as a problem.
- `?target=` accepts the four formats the server renders even when the
  `formats` User-Agent map does not list them (`formats` only routes UAs).
- a stopped sweep no longer misattributes probe results: the parallel map
  compacted `None` slots while the workers take indices out of order, so after a
  stop a result could be recorded for another node in the registry
  (`parallel_map_slots` keeps the positions for the probe list).
- the published artifact has a stable order (by name, then identity): the pool
  order follows the retest priority, so an unchanged working set used to
  rewrite the artifact, rotate history and change the ETag on every sweep.
- an unknown or typo'd config key is reported (a warning on load, a problem in
  `validate`) instead of being silently ignored: `token_fil` for `token_file`
  used to leave the service public without a diagnostic. Unknown keys are still
  accepted, for forward compatibility.
- a `test.check_url` that does not return 204 is reported once per sweep with
  the actual code (every node would otherwise be marked dead and the registry
  poisoned, with no hint pointing at the URL); a URL that breaks again after
  being fixed is reported again. An empty `check_url` is a `validate` problem,
  and `validate` prints the URL.
- `resolve_ip` resolves a host in one thread (parallel callers wait for the
  result) and keeps a failed lookup for 10 minutes, instead of spawning a
  resolver thread on every call and retrying a dead domain forever.
- the Xray probe waits until its SOCKS port accepts (up to 3 s, or until the
  process exits) instead of a fixed 350 ms, so a slow start on a loaded machine
  is no longer recorded as a dead node.
- `allowInsecure`/`insecure` is honoured for every protocol (vless and vmess
  used to ignore it, hysteria2/tuic/anytls only partly): a node that disables
  certificate verification is never tested or published.
- collection names are validated consistently: Win32-invalid characters
  (`* ? < > | "`) are a `validate` problem, `serve` refuses an unusable name
  instead of starting, and the HTTP server never serves a Windows device name
  (`CON`, `NUL`, ...).
- a sweep aborts with a clear error when the Xray or curl binary is missing,
  instead of marking every node dead and poisoning the registry.
- the HTTP server percent-decodes the request path and the index page
  percent-encodes collection names (the GUI subscription link too), so a valid
  name with a space, `#` or non-ASCII characters is reachable; an encoded
  separator is rejected after decoding, and collection names with control
  characters (a NUL truncates paths in Win32 APIs) are rejected everywhere.
- `subd build` exits 1 when it could not produce a usable pool (all sources
  failed, nothing parsed, no sources, or a file could not be written) instead
  of always 0; `run` and the GUI engine keep cycling on the logged error.
- `build` keeps the previous `pool.json` when a sweep parses no usable node,
  not only when every source fails: a changed subscription format no longer
  wipes the pool (delete the file to accept an empty pool).
- only nodes that reached the baseline and served at least one service are
  published: a baseline-only node used to appear with an empty service list,
  contradicting the documented invariant (it is still tracked in the registry).
  The first sweep after the upgrade may be held by the shrink guard because the
  old artifact still contains such nodes - delete or move it to accept the
  smaller set.
- state writers are serialized across processes with an OS lock
  (`<data_dir>/subd.lock`): a second daemon, a rollback or a restore now fails
  with a clear message instead of interleaving with a running sweep. The lock is
  released by the OS on exit and is never backed up. `subd backup` takes a
  shared lock, so a snapshot cannot mix moments; when a writer holds the lock it
  falls back to the best-effort copy with a warning.
- `subd run` keeps the last good config when the file is edited into something
  invalid: the error is logged and retried on the next cycle instead of
  stopping the daemon (an empty source list or an unusable collection name
  counts as invalid, and a changed `listen`/`data_dir`/`token_file`/`formats`
  is reported as needing a restart). The GUI engine uses the same reload.
- `/share/<name>` only serves configured collection artifacts: `registry.json`,
  `pool.json`, reports, probe configs and artifact history are no longer
  reachable over HTTP.
- a configured but missing, unreadable or empty `token_file` stops `serve`/`run`
  instead of silently serving without authentication; token comparison is
  constant-time.
- a corrupt `registry.json` is reported instead of being replaced by an empty
  one; entries written by other versions keep their unknown fields; save errors
  are no longer ignored.
- probe configs (they contain node credentials) are created with mode 600,
  removed on every exit path, and their Xray process is killed on panic; probe
  ports and file names are unique across concurrent sweeps.
- the HTTP server is bounded: 64 concurrent connections, 10 s socket timeouts,
  split requests are read fully, HEAD returns no body.
- Clash output represents `httpupgrade` nodes as `network: ws` with
  `ws-opts.v2ray-http-upgrade: true` (mihomo's HTTP-upgrade handshake) instead of
  letting an unknown `network` fall back to TCP.
- sing-box output skips `httpupgrade`/`xhttp` nodes instead of silently
  downgrading them to plain TCP; `http`/h2 nodes are emitted as the `http`
  transport with their path and host.
- the h2 transport is only emitted where the client supports it: mihomo takes
  it for vless/vmess (a trojan node is skipped instead of silently using TCP)
  and sing-box for vless/vmess/trojan (skipped on shadowsocks and the other
  protocols without a transport).
- a Clash/Sub-Store proxy that carries both `http-opts` and `h2-opts` is
  imported instead of being dropped as a duplicate field (mihomo picks by
  `network`); a vmess link writes only the options of its actual transport, and
  URL links write h2 as `type=http` (the vmess JSON keeps `net: h2`).
- mihomo's `http` transport (HTTP/1.1 masking) is no longer confused with `h2`:
  a Clash profile (YAML or the `{"proxies": ...}` JSON form) imports it as
  `http1` with the vhost from `http-opts.headers.Host`. Xray probes only
  HTTP/2, so such a node is skipped by the sweep (before the TCP check, and not
  counted as a failure) instead of being marked dead; Clash output keeps it,
  sing-box and links skip it. Dedup keeps an h2 copy over an http1 one.
- HTTP/1.1 masking options are not dropped anymore: `http-opts.method` and the
  raw `headers` map survive import and Clash export, so such a node round trips
  faithfully (only the first `path` value is kept). An imported `headers.Host`
  is never overwritten by the model's host, since mihomo reads the header.
- null (or unexpected) values in `http-opts` fields no longer drop the whole
  proxy: they fall back to the client default (`path` "/", the rest empty).
- Clash YAML output escapes U+2028/U+2029/U+FEFF: YAML 1.1 parsers treat them
  as line breaks (or reject them), which silently changed the value.
- artifact history snapshots never overwrite each other: a publish or rollback
  in the same second as an existing snapshot moves to the next free second, and
  `rollback` honours `artifact_history` (it used to keep snapshots forever).
- the registry is backed up to `registry.json.bak` before every save, and the
  registry is saved before artifacts are published, so a failed artifact
  write no longer discards the sweep's probe results.
- source fetch errors no longer echo the source URL (it can embed a token).
- a sweep can be stopped (Ctrl-C / UI Stop) between probes: finished results are
  kept in the registry, no partial artifact is published.
- `test.workers` is clamped, `interval_hours` and `registry_keep_days` no longer
  overflow, and IPv6 hosts survive parse/format round trips.
- Docker: the published port matches the default listen port; the README
  documents that `listen` must be `0.0.0.0` inside the container.
- a best-effort backup no longer fails when a sweep prunes a history file
  between the listing and the read: the vanished file is skipped.
- `build`/`check` wait up to 3 s for a short backup or rollback instead of
  skipping the whole cycle.

### Changed

- the HTTP server caches the rendered Clash/sing-box/b64 bodies by ETag
  (artifact content + format + version): a popular subscription is parsed and
  rendered once instead of per request; the cache is bounded and drops old
  representations.
- the proxy identity used for dedup and the registry now includes the protocol
  and its credentials (`vless:uuid@h:443`, `ss:cipher:pw@h:443`,
  `tuic:uuid:pw@h:443`): nodes sharing a credential but differing in protocol
  or cipher no longer merge. `registry.json` is migrated to schema 3 on load
  (entries without a stored proxy keep their old key).
- Source fetching is parallel (up to 8 at a time) and each worker parses its
  source right away: one slow or dead source no longer stalls the cycle for its
  30 s timeout, raw bodies are not all kept in memory, per-source failures stay
  isolated and the source order is kept.
- a config edited during the wait between cycles is re-read within a minute:
  `run` and the GUI engine check the file every minute and a fixed config ends
  the wait instead of applying after the whole interval.
- the GUI, the default service names (`Media`, `Games` in new configs) and
  the node label for a node working everywhere (`all`) are English; the
  Russian `README.ru.md` was dropped, so the repository docs and code are
  English-only. Existing configs and artifacts keep their stored names.

## [1.0.0] - 2026-12-21

### Changed

- The embedded engine in the GUI reloads the config each cycle like `subd run`
  (`listen`, `token` and `data_dir` still need a restart).
- `run` reloads the collection list into the HTTP server each cycle, so a new
  collection is served as soon as it is published (no restart).
- Pool deduplication now merges metadata from duplicate copies of the same node
  (transport options, SNI, ALPN, ...): a node listed by several sources keeps
  the richest details instead of whichever source came first.
- Data formats frozen: `registry.json` schema marker with migrations and a
  compatibility fixture test; the HTTP API is documented as stable.
- Packaging for the common package managers, multi-arch Docker image
  (`mlnekit/subd:1.0.0`), `rust-toolchain.toml`, and a complete documentation
  pass (README, ARCHITECTURE, DESIGN in sync).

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

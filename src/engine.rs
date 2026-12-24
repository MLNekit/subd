//! Reusable engine operations behind the CLI and the UI.

use crate::config::{CollectionCfg, Config};
use crate::model::Proxy;
use crate::{check, format, fsutil, logging, parse, registry, xray};
use std::path::PathBuf;
use std::time::Duration;

pub(crate) fn fetch(url: &str) -> Result<String, String> {
    let resp = ureq::get(url)
        .timeout(Duration::from_secs(30))
        .call()
        .map_err(|e| match &e {
            // Never echo the URL: subscription URLs often embed a token.
            ureq::Error::Status(code, _) => format!("http status {code}"),
            ureq::Error::Transport(_) => format!("transport: {}", e.kind()),
        })?;
    resp.into_string().map_err(|e| format!("body: {e}"))
}

/// One source fetched and parsed in a worker thread.
struct FetchedSource {
    ok: bool,
    bytes: usize,
    parsed: usize,
    error: String,
    proxies: Vec<Proxy>,
}

fn fetch_source(s: &crate::config::Source) -> FetchedSource {
    match fetch(&s.url) {
        Ok(body) => {
            let mut proxies = parse::parse_source(&body);
            for p in &mut proxies {
                p.source = Some(s.name.clone());
            }
            FetchedSource {
                ok: true,
                bytes: body.len(),
                parsed: proxies.len(),
                error: String::new(),
                proxies,
            }
        }
        Err(error) => FetchedSource {
            ok: false,
            bytes: 0,
            parsed: 0,
            error,
            proxies: Vec::new(),
        },
    }
}

/// Fetch every source, parse, apply the pool policy and write `pool.json`
/// plus the `sources.json` sidecar. `Err` when nothing usable was fetched or a
/// file could not be written: the CLI turns it into a non-zero exit code.
pub fn build(cfg: &Config) -> Result<(), String> {
    let never = std::sync::atomic::AtomicBool::new(false);
    build_stoppable(cfg, &never)
}

/// Like [`build`], but a stop flag ends it: no new source is fetched once it
/// is set, and nothing is written when it was set during the fetch (the
/// previous pool stays). The fetch itself is bounded by its 30 s timeout.
pub fn build_stoppable(cfg: &Config, stop: &std::sync::atomic::AtomicBool) -> Result<(), String> {
    use std::sync::atomic::Ordering;
    let _lock = match crate::lock::DataLock::acquire_wait(
        std::path::Path::new(&cfg.data_dir),
        Duration::from_secs(3),
    ) {
        Ok(l) => l,
        Err(e) => {
            logging::error(&e);
            return Err(e);
        }
    };
    if stop.load(Ordering::SeqCst) {
        return Ok(());
    }
    // Fetch in parallel: one dead source must not stall the cycle for its 30 s
    // timeout while the others are already done. The worker parses too, so a
    // large body is dropped as soon as it is converted instead of every body
    // being held at once. Results keep the source order.
    let workers = cfg.sources.len().clamp(1, 8);
    let fetched = check::parallel_map(&cfg.sources, workers, |_, s| {
        if stop.load(Ordering::SeqCst) {
            // the caller is stopping: do not start another fetch
            return FetchedSource {
                ok: false,
                bytes: 0,
                parsed: 0,
                error: String::new(),
                proxies: Vec::new(),
            };
        }
        fetch_source(s)
    });
    if stop.load(Ordering::SeqCst) {
        logging::info("stopped during build: pool and sources not written");
        return Ok(());
    }
    let mut all: Vec<Proxy> = Vec::new();
    let mut source_stats: Vec<serde_json::Value> = Vec::new();
    let mut failed = 0usize;
    for (s, f) in cfg.sources.iter().zip(fetched) {
        if f.ok {
            logging::debug(&format!(
                "{:<20} {:>5} parsed  ({} bytes)",
                s.name, f.parsed, f.bytes
            ));
            source_stats.push(serde_json::json!(
                {"name": s.name, "parsed": f.parsed, "failed": false}));
            all.extend(f.proxies);
        } else {
            failed += 1;
            logging::warn(&format!("{:<20} FAILED: {}", s.name, f.error));
            source_stats.push(serde_json::json!(
                {"name": s.name, "parsed": 0, "failed": true}));
        }
    }
    let total = all.len();
    let secure: Vec<Proxy> = all.into_iter().filter(Proxy::is_secure).collect();
    let secure_count = secure.len();
    let dedup = dedup_pool(secure);
    logging::info(&format!(
        "pool: total {} | secure {} | unique {}",
        total,
        secure_count,
        dedup.len()
    ));
    let dir = PathBuf::from(&cfg.data_dir);
    if let Err(e) = std::fs::create_dir_all(&dir) {
        logging::error(&format!("cannot create {}: {e}", dir.display()));
        return Err(format!("cannot create {}: {e}", dir.display()));
    }
    // Unique contribution per source: dedup keeps the first occurrence, so a
    // node is attributed to the source that introduced it.
    let mut unique: std::collections::BTreeMap<&str, usize> = std::collections::BTreeMap::new();
    for p in &dedup {
        if let Some(s) = p.source.as_deref() {
            *unique.entry(s).or_insert(0) += 1;
        }
    }
    for stat in &mut source_stats {
        let name = stat
            .get("name")
            .and_then(|v| v.as_str())
            .unwrap_or("")
            .to_string();
        if let Some(obj) = stat.as_object_mut() {
            obj.insert(
                "unique".into(),
                serde_json::json!(unique.get(name.as_str()).copied().unwrap_or(0)),
            );
        }
    }
    let out = dir.join("pool.json");
    // Nothing usable (every source failed, or they answered but nothing
    // parsed): an empty pool would throw away the previous one.
    let kept = (failed == cfg.sources.len() || dedup.is_empty()) && out.exists();
    if kept {
        logging::error(
            "no usable nodes - keeping the previous pool.json (delete it to accept an empty pool)",
        );
    } else {
        match fsutil::write_atomic(&out, serde_json::to_string(&dedup).unwrap().as_bytes()) {
            Ok(()) => logging::debug(&format!("written {}", out.display())),
            Err(e) => {
                logging::error(&format!("cannot write {}: {e}", out.display()));
                return Err(format!("cannot write {}: {e}", out.display()));
            }
        }
    }
    let mut sidecar = serde_json::json!({"pool_unique": dedup.len(), "sources": source_stats});
    if kept && let Some(obj) = sidecar.as_object_mut() {
        // pool_unique 0 next to a non-empty pool.json would otherwise look
        // like an empty pool instead of a kept stale one
        obj.insert("pool_kept".into(), serde_json::json!(true));
    }
    if let Err(e) = fsutil::write_atomic(&dir.join("sources.json"), sidecar.to_string().as_bytes())
    {
        // pool.json is already renamed: say it, or status/metrics would look
        // like nothing happened while they show the previous source stats
        logging::error(&format!(
            "cannot write sources.json: {e} - pool.json IS updated, status/metrics show the previous source stats"
        ));
        return Err(format!("cannot write sources.json: {e}"));
    }
    if cfg.sources.is_empty() {
        return Err("no sources configured".into());
    }
    if failed == cfg.sources.len() {
        return Err(format!("all {} source(s) failed", cfg.sources.len()));
    }
    if dedup.is_empty() {
        return Err("no usable nodes parsed".into());
    }
    Ok(())
}

/// Deduplicate by identity, merging metadata that only one of the copies has:
/// the same node is often listed by several sources with different detail.
pub fn dedup_pool(nodes: Vec<Proxy>) -> Vec<Proxy> {
    // A copy Xray cannot probe (http1, h2, reality over an unsupported
    // transport, ...) must never shadow a probeable copy of the same node:
    // the first copy wins, so keep the unprobeable ones last (stable).
    let (mut nodes, unprobeable): (Vec<Proxy>, Vec<Proxy>) =
        nodes.into_iter().partition(xray::probe_supported);
    nodes.extend(unprobeable);
    let mut idx: std::collections::HashMap<String, usize> = std::collections::HashMap::new();
    let mut out: Vec<Proxy> = Vec::new();
    for p in nodes {
        match idx.get(&p.ident()) {
            Some(&i) => merge_missing(&mut out[i], &p),
            None => {
                idx.insert(p.ident(), out.len());
                out.push(p);
            }
        }
    }
    out
}

fn merge_missing(dst: &mut Proxy, src: &Proxy) {
    dst.tls |= src.tls;
    if dst.sni.is_none() {
        dst.sni = src.sni.clone();
    }
    if dst.alpn.is_empty() {
        dst.alpn = src.alpn.clone();
    }
    if dst.fingerprint.is_none() {
        dst.fingerprint = src.fingerprint.clone();
    }
    if dst.reality.is_none() {
        dst.reality = src.reality.clone();
    }
    if dst.ws.is_none() {
        dst.ws = src.ws.clone();
    }
    if dst.grpc.is_none() {
        dst.grpc = src.grpc.clone();
    }
    if dst.xhttp.is_none() {
        dst.xhttp = src.xhttp.clone();
    }
    if dst.http.is_none() {
        dst.http = src.http.clone();
    }
    if dst.network.is_none() {
        dst.network = src.network.clone();
    }
    if dst.flow.is_none() {
        dst.flow = src.flow.clone();
    }
    if dst.cipher.is_none() {
        dst.cipher = src.cipher.clone();
    }
    if dst.alter_id.is_none() {
        dst.alter_id = src.alter_id;
    }
    if dst.name.is_none() {
        dst.name = src.name.clone();
    }
}

/// Measure the local (non-network) cost of each phase on a pool.
pub fn bench(pool: &[Proxy]) -> String {
    use std::hint::black_box;
    use std::time::Instant;
    let iters = 5u32;
    let mut out = String::new();
    let n = pool.len();

    let links = format::to_links(pool);
    let source = parse::b64_encode(&links);
    let t = Instant::now();
    for _ in 0..iters {
        black_box(parse::parse_source(black_box(&source)));
    }
    out.push_str(&format!(
        "parse     {:>5} links   {:>8.1} ms/iter\n",
        n,
        t.elapsed().as_secs_f64() * 1000.0 / iters as f64
    ));

    for (label, f) in [
        ("format b64     ", format::to_b64 as fn(&[Proxy]) -> String),
        ("format clash   ", format::to_clash),
        ("format singbox ", format::to_singbox),
    ] {
        let t = Instant::now();
        for _ in 0..iters {
            black_box(f(black_box(pool)));
        }
        out.push_str(&format!(
            "{}     {:>8.1} ms/iter\n",
            label,
            t.elapsed().as_secs_f64() * 1000.0 / iters as f64
        ));
    }

    let t = Instant::now();
    for _ in 0..iters {
        for p in pool {
            black_box(xray::config(black_box(p), 10000, None));
        }
    }
    out.push_str(&format!(
        "check local         {:>8.1} ms/iter  (xray outbound per node)\n",
        t.elapsed().as_secs_f64() * 1000.0 / iters as f64
    ));

    let svc = vec!["YouTube".to_string()];
    let t = Instant::now();
    for _ in 0..iters {
        for p in pool {
            black_box(check::display_name(black_box(p), &svc, 11, "SE", "NL"));
        }
    }
    out.push_str(&format!(
        "naming              {:>8.1} ms/iter\n",
        t.elapsed().as_secs_f64() * 1000.0 / iters as f64
    ));
    out
}

/// Bench on the current pool; returns a human-readable report or an error line.
pub fn bench_report(cfg: &Config) -> String {
    let pool_path = std::path::Path::new(&cfg.data_dir).join("pool.json");
    let raw = match std::fs::read_to_string(&pool_path) {
        Ok(raw) => raw,
        // a missing pool is the normal first-run state
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            return format!(
                "no pool at {} - run `subd build` first\n",
                pool_path.display()
            );
        }
        Err(e) => return format!("pool {} is unreadable: {e}\n", pool_path.display()),
    };
    match serde_json::from_str::<Vec<Proxy>>(&raw) {
        Ok(pool) => bench(&pool),
        Err(e) => format!("pool {} is corrupt: {e}\n", pool_path.display()),
    }
}

/// Human summary of the last sweep, the registry and the artifact.
pub fn status(cfg_path: &str, cfg: &Config) -> String {
    let data = std::path::Path::new(&cfg.data_dir);
    let mut out = format!("config:   {cfg_path}\ndata_dir: {}\n", cfg.data_dir);
    out.push_str(&format!(
        "token:    {}\n",
        // the file state, not just the key: a missing token file would
        // otherwise be reported as configured
        match crate::config::read_token(cfg) {
            Ok(Some(_)) => format!(
                "configured (from {})",
                cfg.token_file.as_deref().unwrap_or("?")
            ),
            Ok(None) => "not configured".into(),
            Err(e) => format!("configured but unusable: {e}"),
        }
    ));
    out.push_str(&format!(
        "collections: {}\n",
        cfg.effective_collections()
            .iter()
            .map(|c| c.name.clone())
            .collect::<Vec<_>>()
            .join(", ")
    ));
    match std::fs::read_to_string(data.join("report.json")) {
        Ok(raw) => match serde_json::from_str::<serde_json::Value>(&raw) {
            Ok(v) => out.push_str(&format!(
                "last sweep: {}\n",
                serde_json::to_string_pretty(&v).unwrap_or_default()
            )),
            Err(_) => out.push_str("last sweep: report.json is unreadable\n"),
        },
        Err(_) => out.push_str("last sweep: no report yet\n"),
    }
    match registry::Registry::load(&data.join("registry.json")) {
        Ok(reg) => {
            let alive = reg.entries.values().filter(|e| e.fails == 0).count();
            out.push_str(&format!(
                "registry: {} nodes ({} without failures), {} geo entries\n",
                reg.entries.len(),
                alive,
                reg.geo.len()
            ));
        }
        // no counter next to it: "0 nodes" would contradict UNREADABLE
        Err(e) => out.push_str(&format!("registry: UNREADABLE - {e}\n")),
    }
    for col in cfg.effective_collections() {
        let artifact = data.join(format!("{}.json", col.name));
        match std::fs::metadata(&artifact) {
            Ok(m) => out.push_str(&format!(
                "artifact {}: {} ({} bytes)\n",
                col.name,
                artifact.display(),
                m.len()
            )),
            Err(_) => out.push_str(&format!(
                "artifact {}: {} missing\n",
                col.name,
                artifact.display()
            )),
        }
    }
    if let Ok(m) = std::fs::metadata(data.join("registry.json.bak")) {
        out.push_str(&format!("registry backup: {} bytes\n", m.len()));
    }
    // a sidecar without a `sources` list is malformed, not "0 sources": skip it
    let sources = std::fs::read_to_string(data.join("sources.json"))
        .ok()
        .and_then(|raw| serde_json::from_str::<serde_json::Value>(&raw).ok());
    if let Some(v) = sources
        && let Some(list) = v.get("sources").and_then(|s| s.as_array()).cloned()
    {
        let failed = list
            .iter()
            .filter(|s| s.get("failed").and_then(|f| f.as_bool()).unwrap_or(false))
            .count();
        out.push_str(&format!(
            "sources: {} ({} failed, pool unique {}{})\n",
            list.len(),
            failed,
            v.get("pool_unique").and_then(|n| n.as_u64()).unwrap_or(0),
            if v.get("pool_kept")
                .and_then(|k| k.as_bool())
                .unwrap_or(false)
            {
                ", pool kept"
            } else {
                ""
            }
        ));
        for s in list {
            out.push_str(&format!(
                "  {:<20} parsed {:>6}  unique {:>6}  {}\n",
                s.get("name").and_then(|x| x.as_str()).unwrap_or("?"),
                s.get("parsed").and_then(|x| x.as_u64()).unwrap_or(0),
                s.get("unique").and_then(|x| x.as_u64()).unwrap_or(0),
                if s.get("failed").and_then(|x| x.as_bool()).unwrap_or(false) {
                    "FAILED"
                } else {
                    "ok"
                },
            ));
        }
    }
    out
}

/// Human summary of the artifact history of every configured collection.
pub fn history(cfg: &Config) -> String {
    let data = std::path::Path::new(&cfg.data_dir);
    let mut out = String::new();
    for col in cfg.effective_collections() {
        let files = check::history_files(data, &col.name);
        out.push_str(&format!("{}: {} history file(s)\n", col.name, files.len()));
        for (stamp, path) in files.iter().rev().take(10) {
            let size = std::fs::metadata(path).map(|m| m.len()).unwrap_or(0);
            out.push_str(&format!("  {stamp}  {size} bytes\n"));
        }
        if files.len() > 10 {
            out.push_str(&format!("  ... {} older\n", files.len() - 10));
        }
    }
    out
}

/// Restore a history artifact as the current artifact. The current one is
/// moved into history first (when history is enabled), so a rollback can
/// itself be rolled back.
pub fn rollback(cfg: &Config, collection: &str, stamp: &str) -> Result<String, String> {
    let name = CollectionCfg {
        name: collection.to_string(),
        ..Default::default()
    };
    if let Some(p) = name.name_problem() {
        return Err(p);
    }
    if !cfg
        .effective_collections()
        .iter()
        .any(|c| c.name == collection)
    {
        return Err(format!("collection {collection} is not in the config"));
    }
    let data = std::path::Path::new(&cfg.data_dir);
    // a sweep in another process must not publish over this rollback
    let _lock = crate::lock::DataLock::acquire(data)?;
    let files = check::history_files(data, collection);
    // the file form uses '-' between the time fields; accept the ':' form too
    let wanted = stamp.replace(':', "-");
    let (_, path) = files
        .iter()
        .find(|(s, _)| *s == wanted)
        .ok_or_else(|| format!("no history {stamp} for {collection}"))?;
    let raw = std::fs::read_to_string(path)
        .map_err(|e| format!("cannot read {}: {e}", path.display()))?;
    let list: Vec<Proxy> =
        serde_json::from_str(&raw).map_err(|e| format!("corrupt history file: {e}"))?;
    let current = data.join(format!("{collection}.json"));
    let cur = match std::fs::read(&current) {
        Ok(c) => Some(c),
        // no artifact yet: nothing to keep
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => None,
        // an unreadable artifact must not be overwritten silently: the
        // rollback would be irreversible, the old artifact lost
        Err(e) => {
            return Err(format!(
                "cannot read the current artifact {}: {e}",
                current.display()
            ));
        }
    };
    let keep = cfg.artifact_history;
    let saved = if keep > 0 {
        match cur.as_deref().filter(|c| *c != raw.as_bytes()) {
            Some(cur) => Some(
                check::save_history(data, collection, cur, &check::now_iso())
                    .map_err(|e| format!("cannot keep the current artifact: {e}"))?,
            ),
            // nothing to keep (same content or no artifact)
            None => None,
        }
    } else {
        None
    };
    fsutil::write_atomic(&current, raw.as_bytes()).map_err(|e| e.to_string())?;
    // only after a successful write: a failed one must not have pruned the
    // snapshot it was restoring (it is the only copy then)
    if keep > 0 {
        // same limit as a publish: a rollback must not grow history forever,
        // and never prunes the snapshot it just wrote
        check::prune_history(data, collection, keep, saved.as_deref());
    }
    Ok(format!(
        "restored {collection} from {stamp}: {} nodes",
        list.len()
    ))
}

/// One artifact file for the `nodes` view: a missing file is empty, an
/// unreadable one is reported (membership would silently look absent).
fn read_artifact(data: &std::path::Path, name: &str) -> Result<Vec<Proxy>, String> {
    match std::fs::read_to_string(data.join(name)) {
        Ok(raw) => serde_json::from_str(&raw).map_err(|e| {
            format!("warning: {name}: unreadable ({e}) - membership may be incomplete")
        }),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(Vec::new()),
        Err(e) => Err(format!(
            "warning: {name}: unreadable ({e}) - membership may be incomplete"
        )),
    }
}

/// Read-only registry view for an operator: why is a node missing from the
/// subscription? Sorted by last test, newest first. The registry key contains
/// the credentials, so only the protocol and the endpoint are printed.
pub fn nodes(cfg: &Config, limit: usize) -> String {
    let data = std::path::Path::new(&cfg.data_dir);
    let reg = match registry::Registry::load(&data.join("registry.json")) {
        Ok(r) => r,
        Err(e) => return format!("registry: UNREADABLE - {e}\n"),
    };
    // where each identity is right now: the pool and every published artifact
    let mut warnings: Vec<String> = Vec::new();
    let mut pool: std::collections::HashSet<String> = std::collections::HashSet::new();
    match read_artifact(data, "pool.json") {
        Ok(list) => pool.extend(list.into_iter().map(|p| p.ident())),
        Err(e) => warnings.push(e),
    }
    let mut in_art: std::collections::BTreeMap<String, std::collections::BTreeSet<String>> =
        std::collections::BTreeMap::new();
    for col in cfg.effective_collections() {
        match read_artifact(data, &format!("{}.json", col.name)) {
            Ok(list) => {
                for p in list {
                    in_art
                        .entry(p.ident())
                        .or_default()
                        .insert(col.name.clone());
                }
            }
            Err(e) => warnings.push(e),
        }
    }
    let mut entries: Vec<(&String, &registry::Entry)> = reg.entries.iter().collect();
    entries.sort_by(|a, b| {
        b.1.last_epoch
            .cmp(&a.1.last_epoch)
            .then_with(|| a.0.cmp(b.0))
    });
    let mut out = format!("registry: {} node(s)\n", entries.len());
    for w in &warnings {
        out.push_str(w);
        out.push('\n');
    }
    out.push_str(&format!(
        "{:<7} {:<30} {:>5} {:>5} {:>8}  {:<20} {:<5} {:<12} {:<22} {}\n",
        "KIND",
        "SERVER:PORT",
        "WINS",
        "FAILS",
        "LATENCY",
        "LAST TEST",
        "POOL",
        "ARTIFACTS",
        "EXIT",
        "SERVICES"
    ));
    for (key, e) in entries.iter().take(limit) {
        let (kind, endpoint) = match &e.proxy {
            Some(p) => (p.kind.clone(), format!("{}:{}", p.server, p.port)),
            None => (
                "?".to_string(),
                safe_tail(key).unwrap_or_else(|| "(endpoint hidden)".into()),
            ),
        };
        let ident = e.proxy.as_ref().map(Proxy::ident);
        let pool_mark = match &ident {
            Some(i) if pool.contains(i) => "pool",
            _ => "-",
        };
        let artifacts = ident
            .as_ref()
            .and_then(|i| in_art.get(i))
            .map(|v| v.iter().cloned().collect::<Vec<_>>().join(","))
            .unwrap_or_else(|| "-".into());
        // the exit IP with the country the geo cache knows for it
        let exit = e
            .routing
            .as_ref()
            .and_then(|r| r.get("main_exit"))
            .and_then(|v| v.as_str())
            // only a real IP: a hostile echo could inject terminal escapes
            .filter(|ip| ip.parse::<std::net::IpAddr>().is_ok())
            .unwrap_or("");
        let exit = match reg.geo.get(exit) {
            Some(cc) if !cc.is_empty() => format!("{exit} {cc}"),
            _ if !exit.is_empty() => exit.to_string(),
            _ => "-".to_string(),
        };
        out.push_str(&format!(
            "{:<7} {:<30} {:>5} {:>5} {:>6}ms  {:<20} {:<5} {:<12} {:<22} {}\n",
            kind,
            endpoint,
            e.wins,
            e.fails,
            e.latency,
            e.last_test,
            pool_mark,
            artifacts,
            exit,
            e.services.join(", ")
        ));
    }
    if entries.len() > limit {
        out.push_str(&format!("... {} more (--limit N)\n", entries.len() - limit));
    }
    // entries a newer version wrote and this one cannot parse: kept verbatim,
    // and they explain a node that is not in the artifact
    let unparsed = reg.unparsed_keys();
    if !unparsed.is_empty() {
        out.push_str(&format!(
            "unparsed registry entries: {} (kept verbatim)\n",
            unparsed.len()
        ));
        for key in unparsed.iter().take(limit) {
            out.push_str(&format!(
                "  {}\n",
                safe_tail(key).unwrap_or_else(|| "(endpoint hidden)".into())
            ));
        }
        if unparsed.len() > limit {
            out.push_str(&format!(
                "  ... {} more (--limit N)\n",
                unparsed.len() - limit
            ));
        }
    }
    out
}

/// The endpoint of a registry key, when its tail really looks like one. The
/// key contains credentials, so anything else (a password, a malformed tail)
/// must be hidden: a password can contain a colon and a number.
fn safe_tail(key: &str) -> Option<String> {
    let tail = key.rsplit_once('@').map(|(_, rest)| rest)?;
    let (h, port) = tail.rsplit_once(':')?;
    if h.is_empty() || port.parse::<u16>().is_err() {
        return None;
    }
    let host_ok = h.parse::<std::net::IpAddr>().is_ok()
        || h == "localhost"
        || (h.contains('.')
            && h.bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-')));
    host_ok.then(|| tail.to_string())
}

/// Human listing of a backups directory (newest first).
pub fn backups_text(root: &std::path::Path) -> Result<String, String> {
    let list = crate::backup::list(root)?;
    if list.is_empty() {
        return Ok(format!("no backups in {}\n", root.display()));
    }
    let mut out = String::new();
    for e in list {
        // a non-UTF-8 name is shown lossily; its id is what commands accept
        let id = if e.id == e.name {
            String::new()
        } else {
            format!("  [{}]", e.id)
        };
        match e.summary {
            Some(s) => out.push_str(&format!(
                "{}  {:>3} file(s)  {:>10} B  {}{id}\n",
                e.name, s.files, s.bytes, s.created
            )),
            None => out.push_str(&format!("{}  INVALID (not restorable){id}\n", e.name)),
        }
    }
    Ok(out)
}

/// Output formats of [`export`].
pub const EXPORT_FORMATS: &[&str] = &["json", "links", "b64", "clash", "singbox"];

/// Render an artifact (JSON proxy list) in a client format, for scripts and
/// debugging without the HTTP server.
pub fn export(fmt: &str, input: &str) -> Result<String, String> {
    if !EXPORT_FORMATS.contains(&fmt) {
        return Err(format!(
            "unknown format {fmt}: {}",
            EXPORT_FORMATS.join("|")
        ));
    }
    let list: Vec<Proxy> = serde_json::from_str(input).map_err(|e| format!("bad artifact: {e}"))?;
    if fmt == "json" {
        // the artifact as stored, exactly like the HTTP json branch
        return Ok(input.to_string());
    }
    match fmt {
        "links" => Ok(format::to_links(&list)),
        "b64" => Ok(format::to_b64(&list)),
        "clash" => Ok(format::to_clash(&list)),
        _ => Ok(format::to_singbox(&list)),
    }
}

/// Is the Xray binary runnable? (absolute path or found on PATH)
pub fn check_binary(bin: &str) -> bool {
    xray::binary_available(bin)
}

/// Validate a config: prints effective settings and problems, returns an exit code.
pub fn validate(path: &str, cfg: &Config) -> i32 {
    let mut problems = config_problems(cfg);
    // a typo'd key is silently ignored on load (e.g. `token_fil` leaves the
    // service public): report it here, without rejecting the config.
    // Bounded like the initial load: the file can grow between the two reads.
    if let Ok(raw) = crate::config::read_bounded(path) {
        for k in crate::config::unknown_keys(&raw) {
            problems.push(format!("unknown config key: {k}"));
        }
    }
    let data = std::path::Path::new(&cfg.data_dir);
    println!("config:      {path}");
    println!(
        "data_dir:    {} (exists: {})",
        data.display(),
        data.exists()
    );
    println!("listen:      {}", cfg.listen);
    println!("collection:  {}", cfg.collection);
    println!(
        "collections: {}",
        cfg.effective_collections()
            .iter()
            .map(|c| c.name.clone())
            .collect::<Vec<_>>()
            .join(", ")
    );
    println!("sources:     {}", cfg.sources.len());
    println!("services:    {}", cfg.services.len());
    println!(
        "formats:     {}",
        cfg.formats.keys().cloned().collect::<Vec<_>>().join(", ")
    );
    println!("interval_h:  {}", cfg.interval_hours);
    println!("backup_keep: {}", cfg.backup_keep);
    println!(
        "xray_bin:    {} (found: {})",
        cfg.test.xray_bin,
        check_binary(&cfg.test.xray_bin)
    );
    println!("curl:        (found: {})", check_binary("curl"));
    println!("check_url:   {}", cfg.test.check_url);
    if problems.is_empty() {
        println!("result:      OK");
        0
    } else {
        for p in &problems {
            println!("problem:     {p}");
        }
        println!("result:      {} problem(s)", problems.len());
        1
    }
}

/// Everything `validate` reports as a problem. Deterministic: no network
/// access and no dependency on which tools happen to be installed.
pub(crate) fn config_problems(cfg: &Config) -> Vec<String> {
    let mut problems = Vec::new();
    if cfg.sources.is_empty() {
        problems.push("sources: empty list".to_string());
    }
    for s in &cfg.sources {
        if !s.url.starts_with("http://") && !s.url.starts_with("https://") {
            problems.push(format!("sources[{}]: url is not http(s)", s.name));
        }
    }
    // duplicate source names break tag attribution and `unique` counters
    let mut seen_src: std::collections::HashSet<&str> = std::collections::HashSet::new();
    for s in &cfg.sources {
        if s.name.trim().is_empty() {
            problems.push("source: empty name".to_string());
        } else if !seen_src.insert(s.name.as_str()) {
            problems.push(format!("source {}: duplicate name", s.name));
        }
    }
    for k in cfg.formats.keys() {
        if !matches!(k.as_str(), "json" | "b64" | "clash" | "singbox") {
            problems.push(format!("formats: unknown format '{k}'"));
        }
    }
    if cfg.services.is_empty() {
        problems.push("services: empty list".to_string());
    }
    for col in cfg.effective_collections() {
        if let Some(p) = col.name_problem() {
            problems.push(p);
        }
    }
    // filters that can never match are almost always typos; `includes` is OR,
    // so a collection is only dead when no filter matches anything
    let known_sources: std::collections::HashSet<&str> =
        cfg.sources.iter().map(|s| s.name.as_str()).collect();
    let known_tags: std::collections::HashSet<&str> = cfg
        .sources
        .iter()
        .flat_map(|s| s.tags.iter().map(String::as_str))
        .collect();
    let mut seen_cols: std::collections::HashSet<String> = std::collections::HashSet::new();
    for col in cfg.effective_collections() {
        if !seen_cols.insert(col.name.to_lowercase()) {
            problems.push(format!("collection {}: duplicate name", col.name));
        }
        let filtered = !col.sources.is_empty() || !col.tags.is_empty();
        let src_ok = col
            .sources
            .iter()
            .any(|s| known_sources.contains(s.as_str()));
        let tag_ok = col.tags.iter().any(|t| known_tags.contains(t.as_str()));
        if filtered && !src_ok && !tag_ok {
            problems.push(format!(
                "collection {}: no source or tag filter matches a configured source",
                col.name
            ));
        }
    }
    if cfg.test.workers == 0 {
        problems.push("test.workers: must be > 0".to_string());
    }
    if cfg.test.timeout_sec == 0 {
        problems.push(
            "test.timeout_sec: 0 disables the curl timeout and is treated as the default"
                .to_string(),
        );
    }
    // a baseline request without a URL can never succeed: every node is dead
    if cfg.test.check_url.trim().is_empty() {
        problems.push("test.check_url: empty".to_string());
    }
    if let Some(tf) = &cfg.token_file {
        // A configured token that cannot be read or is empty would make the
        // service public; read_token covers missing files, unreadable files
        // and empty content.
        match crate::config::read_token(cfg) {
            Ok(_) => {
                if let Some(p) = crate::config::token_mode_problem(tf) {
                    problems.push(p);
                }
            }
            Err(e) => problems.push(e),
        }
    }
    // Syntax only: resolving would hit the network (and the system resolver
    // has no timeout), and binding would falsely fail while the service runs.
    let listen_ok = cfg.listen.parse::<std::net::SocketAddr>().is_ok()
        || cfg
            .listen
            .rsplit_once(':')
            .is_some_and(|(h, p)| !h.is_empty() && p.parse::<u16>().is_ok());
    if !listen_ok {
        problems.push(format!("listen {}: not a valid address", cfg.listen));
    }
    let data = std::path::Path::new(&cfg.data_dir);
    if data.exists() && !data.is_dir() {
        problems.push(format!("data_dir {}: not a directory", data.display()));
    } else {
        // The data dir is created on demand: probe the nearest existing
        // ancestor instead of reporting a missing directory as broken.
        let mut probe_dir = data.to_path_buf();
        while !probe_dir.exists() {
            match probe_dir.parent() {
                Some(p) if !p.as_os_str().is_empty() => probe_dir = p.to_path_buf(),
                Some(_) => {
                    probe_dir = std::path::PathBuf::from(".");
                    break;
                }
                None => break,
            }
        }
        if !probe_dir.exists() {
            problems.push(format!(
                "data_dir {}: parent path does not exist",
                data.display()
            ));
        } else {
            let probe = probe_dir.join(format!(".subd-validate-{}", std::process::id()));
            match std::fs::write(&probe, b"x") {
                Ok(()) => {
                    let _ = std::fs::remove_file(&probe);
                }
                Err(e) => problems.push(format!(
                    "data_dir {}: not writable ({e})",
                    probe_dir.display()
                )),
            }
        }
        if data.is_dir()
            && let Err(e) = registry::Registry::load(&data.join("registry.json"))
        {
            problems.push(e);
        }
    }
    problems
}

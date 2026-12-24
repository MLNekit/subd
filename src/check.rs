//! Active sweep of the pool: probe every candidate, publish the working set.
//!
//! The published artifact only contains nodes that answered at least one
//! service. Nodes that vanished from the sources but still work are kept
//! through the registry ("memory") and merged into the artifact.

use crate::config::Config;
use crate::model::Proxy;
use crate::registry::{Entry, Registry};
use crate::xray::{self, TestCfg};
use serde_json::json;
use std::collections::{BTreeMap, HashSet};
use std::path::Path;
use std::sync::Mutex;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

const RETIRED_MAX_FAILS: u32 = 30;
const RECENT_FAILS: u32 = 10;
const DEAD_RETEST_SECS: u64 = 24 * 3600;
const FLAG_A: u32 = 0x1F1E6;

/// Retest plan for a registry entry: lower priority is tested first, `None`
/// means skip this run.
///
/// 0 - never tested, 1 - alive last time, 2 - failing recently,
/// 3 - long dead and due (retested at most once a day).
pub fn retest_priority(e: &Entry, now_epoch: u64) -> Option<u8> {
    if e.last_epoch == 0 {
        return Some(0);
    }
    if e.fails == 0 {
        return Some(1);
    }
    if e.fails <= RECENT_FAILS {
        return Some(2);
    }
    if now_epoch.saturating_sub(e.last_epoch) >= DEAD_RETEST_SECS {
        Some(3)
    } else {
        None
    }
}

/// Sort a retest plan by priority, then oldest test first.
pub fn sort_plan(plan: &mut [(u8, u64, String, Proxy)]) {
    plan.sort_by_key(|(prio, last, _, _)| (*prio, *last));
}

/// Keep at most `max` entries (0 = unlimited) of an already priority-ordered
/// list. Applied to the TCP-reachable nodes, so the cap cannot be eaten by
/// nodes that never reach an Xray probe.
pub fn limit_probes<T>(items: &mut Vec<T>, max: usize) {
    if max > 0 && items.len() > max {
        crate::logging::info(&format!(
            "probe limit: {} candidates, testing {max}",
            items.len()
        ));
        items.truncate(max);
    }
}

/// Run `f` over the items with a fixed number of worker threads, keeping every
/// result at its item's index (a `None` stays a slot).
pub fn parallel_map_slots<T: Sync, R: Send>(
    items: &[T],
    workers: usize,
    f: impl Fn(usize, &T) -> Option<R> + Sync,
) -> Vec<Option<R>> {
    let idx = AtomicUsize::new(0);
    let results: Mutex<Vec<Option<R>>> = Mutex::new((0..items.len()).map(|_| None).collect());
    std::thread::scope(|s| {
        for _ in 0..workers.max(1) {
            s.spawn(|| {
                loop {
                    let i = idx.fetch_add(1, Ordering::SeqCst);
                    if i >= items.len() {
                        break;
                    }
                    let r = f(i, &items[i]);
                    results.lock().unwrap()[i] = r;
                }
            });
        }
    });
    results.into_inner().unwrap()
}

/// [`parallel_map_slots`] without the empty slots - only for closures that
/// never return `None` (or where the position does not matter): the results
/// are compacted, so they can no longer be zipped with the items.
pub fn parallel_map<T: Sync, R: Send>(
    items: &[T],
    workers: usize,
    f: impl Fn(usize, &T) -> R + Sync,
) -> Vec<R> {
    parallel_map_slots(items, workers, |i, item| Some(f(i, item)))
        .into_iter()
        .flatten()
        .collect()
}

pub fn flag(cc: &str) -> String {
    let up: Vec<u32> = cc
        .chars()
        .filter(|c| c.is_ascii_alphabetic())
        .map(|c| c.to_ascii_uppercase() as u32 - 'A' as u32)
        .collect();
    if up.len() != 2 {
        return "?".into();
    }
    up.iter()
        .filter_map(|n| char::from_u32(FLAG_A + n))
        .collect()
}

fn country_from_name(p: &Proxy) -> String {
    let name = p.name.clone().unwrap_or_default();
    let chars: Vec<char> = name.chars().collect();
    for w in chars.windows(2) {
        let a = w[0] as u32;
        let b = w[1] as u32;
        if (FLAG_A..=FLAG_A + 25).contains(&a) && (FLAG_A..=FLAG_A + 25).contains(&b) {
            return format!(
                "{}{}",
                (b'A' + (a - FLAG_A) as u8) as char,
                (b'A' + (b - FLAG_A) as u8) as char
            );
        }
    }
    String::new()
}

fn short_list(items: &[String], limit: usize) -> String {
    let mut s = items
        .iter()
        .take(limit)
        .cloned()
        .collect::<Vec<_>>()
        .join(", ");
    if items.len() > limit {
        s.push_str(", …");
    }
    s
}

pub fn display_name(
    p: &Proxy,
    services: &[String],
    all: usize,
    entry_cc: &str,
    exit_cc: &str,
) -> String {
    let e = if entry_cc.is_empty() {
        country_from_name(p)
    } else {
        entry_cc.to_string()
    };
    let mut head = flag(&e);
    if !exit_cc.is_empty() && exit_cc != e {
        head.push('→');
        head.push_str(&flag(exit_cc));
    }
    let tail = if all > 0 && services.len() == all {
        "all".to_string()
    } else {
        short_list(services, 6)
    };
    format!("{} | {}", head, tail)
}

/// What to do with a freshly probed artifact.
#[derive(Debug, PartialEq, Eq)]
pub enum PublishVerdict {
    Publish,
    KeepEmpty,
    KeepShrunk,
}

/// Decide whether a new artifact replaces the previous one. `max_nodes` is the
/// probe cap: a capped sweep legitimately produces fewer nodes, so the shrink
/// guard compares against what the configuration can produce, not against an
/// older, larger artifact (that would freeze publishing forever).
pub fn publish_verdict(prev: usize, next: usize, max_nodes: usize) -> PublishVerdict {
    if next == 0 {
        return PublishVerdict::KeepEmpty;
    }
    let expected = if max_nodes > 0 {
        prev.min(max_nodes)
    } else {
        prev
    };
    // Threshold on prev, ratio on expected: a small cap must not disable the
    // guard (prev 100 -> next 1 with cap 10 is still a collapse).
    if prev >= 20 && next * 10 < expected * 3 {
        return PublishVerdict::KeepShrunk;
    }
    PublishVerdict::Publish
}

/// Result of trying to publish one collection's artifact.
#[derive(Debug, PartialEq, Eq)]
pub enum PublishOutcome {
    Published(usize),
    Unchanged,
    KeptEmpty,
    KeptShrunk { prev: usize, next: usize },
}

/// Reject a collection name that cannot be one artifact file name: these
/// functions are public, and a separator would write outside the data dir.
fn check_collection(collection: &str) -> Result<(), String> {
    crate::config::CollectionCfg {
        name: collection.to_string(),
        ..Default::default()
    }
    .name_problem()
    .map_or(Ok(()), Err)
}

/// Publish one collection's artifact: unique names, guards, skip an identical
/// file, rotate history and write atomically.
pub fn publish_artifact(
    data: &Path,
    collection: &str,
    mut items: Vec<Proxy>,
    max_nodes: usize,
    history: usize,
    now: &str,
) -> Result<PublishOutcome, String> {
    check_collection(collection)?;
    // The pool order follows the retest priority, which changes after every
    // sweep: the same working set would otherwise rewrite the artifact (and
    // burn a history slot) on every run, change the ETag and shuffle the
    // client selector. Sort first, then make the names unique.
    items.sort_by(|a, b| {
        a.name
            .as_deref()
            .unwrap_or("")
            .cmp(b.name.as_deref().unwrap_or(""))
            .then_with(|| a.ident().cmp(&b.ident()))
    });
    unique_names(&mut items);
    let path = data.join(format!("{collection}.json"));
    // a corrupt giant artifact must not exhaust memory (a valid one is a few
    // MB; 50k nodes are ~40 MB)
    const MAX_ARTIFACT: u64 = 256 << 20;
    match std::fs::metadata(&path) {
        Ok(m) if m.len() > MAX_ARTIFACT => {
            return Err(format!(
                "{collection}: {} is too large ({} bytes) - move or delete it",
                path.display(),
                m.len()
            ));
        }
        _ => {}
    }
    let prev_raw = match std::fs::read_to_string(&path) {
        Ok(raw) => Some(raw),
        // no artifact yet: the first publish
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => None,
        // any other error would silently disable the shrink guard and skip
        // the history rotation before overwriting the file
        Err(e) => {
            return Err(format!("{collection}: cannot read {}: {e}", path.display()));
        }
    };
    // a present but unparsable artifact is not "no previous artifact": the
    // guard and the history rotation would silently be skipped
    let prev = match prev_raw.as_deref() {
        None => 0,
        Some(s) => match serde_json::from_str::<Vec<Proxy>>(s) {
            Ok(v) => v.len(),
            Err(e) => {
                return Err(format!(
                    "{collection}: cannot parse {}: {e} - move or delete it to accept a new artifact",
                    path.display()
                ));
            }
        },
    };
    match publish_verdict(prev, items.len(), max_nodes) {
        // nothing is replaced, but a lowered history limit still applies
        PublishVerdict::KeepEmpty => {
            if history > 0 {
                prune_history(data, collection, history, None);
            }
            return Ok(PublishOutcome::KeptEmpty);
        }
        PublishVerdict::KeepShrunk => {
            if history > 0 {
                prune_history(data, collection, history, None);
            }
            return Ok(PublishOutcome::KeptShrunk {
                prev,
                next: items.len(),
            });
        }
        PublishVerdict::Publish => {}
    }
    let body = serde_json::to_string(&items).unwrap();
    if prev_raw.as_deref() == Some(body.as_str()) {
        // nothing to write, but a lowered history limit still prunes
        if history > 0 {
            prune_history(data, collection, history, None);
        }
        return Ok(PublishOutcome::Unchanged);
    }
    crate::fsutil::write_atomic(&path, body.as_bytes())
        .map_err(|e| format!("{collection}: {e}"))?;
    // Rotate the previous artifact only after the new one is safely on disk,
    // and only if it was a valid artifact (a corrupt file is not history).
    if history > 0
        && let Some(prev_body) = prev_raw
            .as_deref()
            .filter(|raw| serde_json::from_str::<Vec<Proxy>>(raw).is_ok())
    {
        match save_history(data, collection, prev_body.as_bytes(), now) {
            // never prune the snapshot just written: after a clock step back
            // it can be older than existing stamps
            Ok(saved) => prune_history(data, collection, history, Some(&saved)),
            Err(e) => crate::logging::warn(&format!("cannot keep history of {collection}: {e}")),
        }
    }
    Ok(PublishOutcome::Published(items.len()))
}

/// Make display names unique in place: Clash rejects duplicate proxy names and
/// sing-box requires unique outbound tags, while two nodes can easily get the
/// same "country | services" label (e.g. many DE nodes where only YouTube works).
pub fn unique_names(items: &mut [Proxy]) {
    let mut seen: HashSet<String> = HashSet::new();
    // Next suffix per base: rescanning from 2 is quadratic when many nodes
    // share one base name (measured: 3 s for 6000 identical names).
    let mut next: std::collections::HashMap<String, usize> = std::collections::HashMap::new();
    for p in items.iter_mut() {
        let base = p.name.clone().unwrap_or_default();
        if seen.insert(base.clone()) {
            p.name = Some(base);
            continue;
        }
        let n = next.entry(base.clone()).or_insert(2);
        loop {
            let name = format!("{base} #{n}");
            *n += 1;
            // a suffix can be taken by another base name ("a #2" is a base too)
            if seen.insert(name.clone()) {
                p.name = Some(name);
                break;
            }
        }
    }
}

fn geo_lookup(ips: &[String], cache: &mut BTreeMap<String, String>, api: &str, stop: &AtomicBool) {
    let missing: Vec<String> = ips
        .iter()
        .filter(|ip| !ip.is_empty() && !cache.get(*ip).map(|v| !v.is_empty()).unwrap_or(false))
        .cloned()
        .collect::<HashSet<_>>()
        .into_iter()
        .collect();
    for chunk in missing.chunks(100) {
        if stop.load(Ordering::SeqCst) {
            break;
        }
        let body = serde_json::to_string(chunk).unwrap();
        // a short timeout: geo only decorates names and the data lock is held
        // while it waits
        let Ok(resp) = ureq::post(api)
            .timeout(Duration::from_secs(5))
            .send_string(&body)
        else {
            break;
        };
        let Ok(text) = resp.into_string() else { break };
        let Ok(items) = serde_json::from_str::<Vec<serde_json::Value>>(&text) else {
            break;
        };
        for item in items {
            let q = item.get("query").and_then(|v| v.as_str()).unwrap_or("");
            let cc = item
                .get("countryCode")
                .and_then(|v| v.as_str())
                .unwrap_or("");
            if !q.is_empty() {
                cache.insert(q.to_string(), cc.to_string());
            }
        }
    }
}

pub fn now_iso() -> String {
    let secs = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0);
    iso_from_secs(secs)
}

/// `YYYY-MM-DDTHH:MM:SSZ` (UTC) for a Unix timestamp.
fn iso_from_secs(secs: i64) -> String {
    let days = secs.div_euclid(86400);
    let rem = secs.rem_euclid(86400);
    // civil_from_days (Howard Hinnant)
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = if m <= 2 { y + 1 } else { y };
    format!(
        "{:04}-{:02}-{:02}T{:02}:{:02}:{:02}Z",
        y,
        m,
        d,
        rem / 3600,
        (rem % 3600) / 60,
        rem % 60
    )
}

/// Inverse of [`iso_from_secs`] for the `now_iso()` shape - with `:` or, like a
/// history file name, with `-` between the time fields.
fn iso_to_secs(iso: &str) -> Option<i64> {
    let b = iso.as_bytes();
    if b.len() != 20
        || b[4] != b'-'
        || b[7] != b'-'
        || b[10] != b'T'
        || !matches!(b[13], b':' | b'-')
        || !matches!(b[16], b':' | b'-')
        || b[19] != b'Z'
    {
        return None;
    }
    let num = |r: std::ops::Range<usize>| std::str::from_utf8(&b[r]).ok()?.parse::<i64>().ok();
    let (y, m, d) = (num(0..4)?, num(5..7)?, num(8..10)?);
    let (hh, mm, ss) = (num(11..13)?, num(14..16)?, num(17..19)?);
    if !(1..=12).contains(&m) || !(1..=31).contains(&d) || hh > 23 || mm > 59 || ss > 60 {
        return None;
    }
    Some(days_from_civil(y, m, d) * 86_400 + hh * 3600 + mm * 60 + ss)
}

/// Days since 1970-01-01 for a civil date (Howard Hinnant).
fn days_from_civil(y: i64, m: i64, d: i64) -> i64 {
    let y = if m <= 2 { y - 1 } else { y };
    let era = y.div_euclid(400);
    let yoe = y - era * 400;
    let mp = if m > 2 { m - 3 } else { m + 9 };
    let doy = (153 * mp + 2) / 5 + d - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146_097 + doe - 719_468
}

/// Keep `body` as a history snapshot of `collection` at `now` - or at the
/// first free second after it, so two saves in the same second never
/// overwrite each other. Identical content is a no-op. Returns the snapshot
/// path (also for the no-op), so a prune can be told to keep it.
pub fn save_history(
    data: &Path,
    collection: &str,
    body: &[u8],
    now: &str,
) -> Result<std::path::PathBuf, String> {
    check_collection(collection)?;
    let start = iso_to_secs(now).ok_or_else(|| format!("{collection}: bad timestamp {now}"))?;
    for secs in start..start + 3600 {
        let path = data.join(history_name(collection, &iso_from_secs(secs)));
        match std::fs::read(&path) {
            Ok(existing) if existing.as_slice() == body => return Ok(path),
            Ok(_) => continue,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                crate::fsutil::write_atomic(&path, body)
                    .map_err(|e| format!("{collection}: {e}"))?;
                return Ok(path);
            }
            // a directory or an unreadable entry: try the next second
            Err(_) => continue,
        }
    }
    Err(format!("{collection}: no free history slot after {now}"))
}

pub fn history_name(collection: &str, iso: &str) -> String {
    format!("{}.{}.json", collection, iso.replace(':', "-"))
}

/// Existing history files of a collection, oldest first: (stamp, path).
pub fn history_files(data: &Path, collection: &str) -> Vec<(String, std::path::PathBuf)> {
    let prefix = format!("{collection}.");
    let Ok(rd) = std::fs::read_dir(data) else {
        return Vec::new();
    };
    let mut files: Vec<(String, std::path::PathBuf)> = rd
        .flatten()
        // a directory or link with a history name is not history (it must not
        // take a slot and hide a real snapshot)
        .filter(|e| e.file_type().map(|t| t.is_file()).unwrap_or(false))
        .filter_map(|e| {
            let n = e.file_name().to_string_lossy().to_string();
            let stamp = history_stamp(&n, &prefix)?;
            Some((stamp, e.path()))
        })
        .collect();
    files.sort();
    files
}

/// Keep at most `keep` historical artifacts (`<collection>.<stamp>.json`),
/// never the one at `protect` (just written, possibly older than an existing
/// stamp after a clock step back or a restored backup).
pub fn prune_history(data: &Path, collection: &str, keep: usize, protect: Option<&Path>) {
    let files = history_files(data, collection);
    if files.len() > keep {
        for (_, f) in &files[..files.len() - keep] {
            if protect == Some(f.as_path()) {
                continue;
            }
            let _ = std::fs::remove_file(f);
        }
    }
}

/// `<collection>.<YYYY-MM-DDTHH-MM-SSZ>.json` - exactly the shape
/// `history_name` writes. Anything else (the current artifact, or the artifact
/// of another collection whose name starts with ours, like `a.0` for `a`) is
/// not history.
fn history_stamp(name: &str, prefix: &str) -> Option<String> {
    let rest = name.strip_prefix(prefix)?;
    let stamp = rest.strip_suffix(".json")?;
    crate::config::is_history_stamp(stamp).then(|| stamp.to_string())
}

pub fn check(cfg: &Config) -> Result<(), String> {
    let never = AtomicBool::new(false);
    check_stoppable(cfg, &never).map(|_| ())
}

/// A probed node is worth publishing only when it reached the baseline and at
/// least one service worked through it (the documented artifact invariant).
pub(crate) fn publishable(res: &xray::NodeResult) -> bool {
    !res.dead && !res.services.is_empty()
}

/// The registry-update step of a sweep: everything one probe result touches.
pub(crate) struct ProbeSink<'a> {
    pub reg: &'a mut Registry,
    pub current: &'a BTreeMap<String, Proxy>,
    pub up: Vec<(String, Proxy, Vec<String>, String)>,
    pub now: String,
    pub epoch_now: u64,
}

impl ProbeSink<'_> {
    /// Record one result: the registry always learns what was measured, the
    /// publish list only gets a node with a working service.
    pub fn record(&mut self, ident: &str, proxy: &Proxy, res: &xray::NodeResult) {
        let e = self.reg.entries.entry(ident.to_string()).or_default();
        if e.first.is_empty() {
            e.first = self.now.clone();
        }
        e.last_test = self.now.clone();
        e.last_epoch = self.epoch_now;
        if let Some(cur) = self.current.get(ident) {
            e.proxy = Some(cur.clone());
            e.last_seen = self.now.clone();
        }
        if res.dead {
            e.fails += 1;
            e.services.clear();
            // the last success's numbers would read as current
            e.latency = 0;
            e.routing = None;
        } else {
            e.wins += 1;
            e.fails = 0;
            e.services = res.services.clone();
            e.latency = res.latency_ms;
            e.routing = Some(json!({"main_exit": res.main_exit}));
            if publishable(res) {
                self.up.push((
                    ident.to_string(),
                    proxy.clone(),
                    res.services.clone(),
                    res.main_exit.clone(),
                ));
            }
        }
    }
}

/// How a sweep ended.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Sweep {
    /// Every collection was published (or was unchanged).
    Published,
    /// At least one collection was published, at least one kept its previous
    /// artifact: `report.json` says `ok: false`.
    Partial,
    /// The stop flag ended the sweep: the registry is saved, nothing was
    /// published.
    Stopped,
}

/// Like [`check`], but stops between probes when `stop` is set: completed
/// results are written to the registry, artifacts are not published, and the
/// outcome says which of the two happened.
pub fn check_stoppable(cfg: &Config, stop: &AtomicBool) -> Result<Sweep, String> {
    if stop.load(Ordering::SeqCst) {
        return Ok(Sweep::Stopped);
    }
    let data = Path::new(&cfg.data_dir);
    // an unsafe name or a duplicate (one file on Windows/macOS) would write
    // one artifact twice
    if let Some(p) = crate::config::collections_problem(cfg) {
        return Err(p);
    }
    // One sweep at a time across processes: a second daemon or a rollback must
    // not interleave with the registry/artifact writes below. Wait briefly for
    // a backup or rollback instead of skipping the whole cycle.
    let _lock = crate::lock::DataLock::acquire_wait(data, Duration::from_secs(3))?;
    if stop.load(Ordering::SeqCst) {
        // the wait for the lock took the whole budget: nothing was touched
        return Ok(Sweep::Stopped);
    }
    let result = sweep_locked(cfg, stop, data);
    if let Err(e) = &result
        && !stop.load(Ordering::SeqCst)
    {
        // an early failure must not leave the last good sweep looking current
        record_failure(data, e);
    }
    result
}

/// One sweep, with the data lock already held.
fn sweep_locked(cfg: &Config, stop: &AtomicBool, data: &Path) -> Result<Sweep, String> {
    let started = Instant::now();
    // A sweep without its tools would mark every node dead and poison the
    // registry (the memory it exists for): fail loudly instead.
    if !xray::binary_available(&cfg.test.xray_bin) {
        return Err(format!(
            "xray binary not found: {} - cannot probe",
            cfg.test.xray_bin
        ));
    }
    // An old Xray would reject every generated config and the sweep would
    // mark every node dead (poisoning the registry): refuse up front.
    if let Some(v) = xray::xray_version(&cfg.test.xray_bin)
        && v < xray::MIN_VERSION
    {
        return Err(format!(
            "xray {}.{}.{} is too old: {}.{}.{} or newer is required - update the xray binary",
            v.0,
            v.1,
            v.2,
            xray::MIN_VERSION.0,
            xray::MIN_VERSION.1,
            xray::MIN_VERSION.2
        ));
    }
    if !xray::binary_available("curl") {
        return Err("curl not found - cannot probe".into());
    }
    xray::cleanup_stale_probe_files(&cfg.data_dir, Duration::from_secs(24 * 3600));
    let pool_path = data.join("pool.json");
    let pool: Vec<Proxy> = serde_json::from_str(
        &std::fs::read_to_string(&pool_path)
            .map_err(|e| format!("cannot read {}: {e}", pool_path.display()))?,
    )
    .map_err(|e| format!("bad pool {}: {e}", pool_path.display()))?;
    let mut reg = Registry::load(&data.join("registry.json"))?;

    let epoch_now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    let mut current: BTreeMap<String, Proxy> = BTreeMap::new();
    for p in &pool {
        current.entry(p.ident()).or_insert_with(|| p.clone());
    }

    // Test plan: never-tested first, then alive, then recently failing,
    // then long-dead nodes at most once a day (priority 3).
    let mut plan: Vec<(u8, u64, String, Proxy)> = Vec::new();
    for (k, p) in &current {
        let (prio, last) = match reg.entries.get(k) {
            Some(e) => match retest_priority(e, epoch_now) {
                Some(pr) => (pr, e.last_epoch),
                None => continue,
            },
            None => (0, 0),
        };
        plan.push((prio, last, k.clone(), p.clone()));
    }
    for (k, e) in &reg.entries {
        let Some(p) = &e.proxy else { continue };
        // the key is not always the identity (a stale key kept by a schema-3
        // file): a node already in the pool plan must not be probed twice.
        // The key check stays: recording under a key that belongs to another
        // node would misattribute the result.
        if current.contains_key(k)
            || current.contains_key(&p.ident())
            || e.fails > RETIRED_MAX_FAILS
        {
            continue;
        }
        let Some(prio) = retest_priority(e, epoch_now) else {
            continue;
        };
        plan.push((prio, e.last_epoch, k.clone(), p.clone()));
    }
    sort_plan(&mut plan);
    let mut targets: Vec<(String, Proxy)> = plan.into_iter().map(|(_, _, k, p)| (k, p)).collect();

    // A node whose transport Xray cannot speak (mihomo HTTP/1.1 masking, a
    // protocol we do not model) is not a failed probe: drop it before any
    // network work so it costs neither a TCP check nor a probe slot and is
    // never marked dead.
    let before = targets.len();
    targets.retain(|(_, p)| xray::probe_supported(p));
    if targets.len() != before {
        crate::logging::warn(&format!(
            "{} node(s) skipped: transport not supported by Xray",
            before - targets.len()
        ));
    }

    // 1) fast TCP pre-check (parallel: blocking connects in many threads)
    let pre: Vec<bool> = parallel_map(&targets, 64, |_, (_, p)| {
        !stop.load(Ordering::SeqCst) && xray::tcp_open(p, Duration::from_secs(2))
    });
    let mut reachable: Vec<(String, Proxy)> = targets
        .into_iter()
        .zip(pre)
        .filter(|(_, ok)| *ok)
        .map(|(t, _)| t)
        .collect();
    // Probe limit: cap the expensive Xray probes, highest priority first,
    // after the cheap TCP filter.
    limit_probes(&mut reachable, cfg.test.max_nodes);
    // counted here, not at plan time: a retired node skipped by the transport
    // filter, the TCP pre-check or the probe limit was not tested
    let retired_tested = reachable
        .iter()
        .filter(|(k, _)| !current.contains_key(k))
        .count();

    // 2) probe through Xray
    let tcfg = TestCfg {
        xray_bin: cfg.test.xray_bin.clone(),
        timeout_sec: cfg.test.probe_timeout(),
        work_dir: cfg.data_dir.clone(),
    };
    let services: Vec<(String, String)> = cfg
        .services
        .iter()
        .map(|s| (s.name.clone(), s.url.clone()))
        .collect();
    // one baseline warning per sweep: a URL that breaks again is reported again
    xray::reset_baseline_warning();
    let workers = cfg.test.worker_count();
    if workers != cfg.test.workers {
        crate::logging::warn(&format!(
            "test.workers {} clamped to {workers}",
            cfg.test.workers
        ));
    }
    // slots, not compaction: a stopped worker leaves None in the middle and the
    // results are zipped with the nodes they came from
    let results: Vec<Option<xray::NodeResult>> =
        parallel_map_slots(&reachable, workers, |i, (_, p)| {
            if stop.load(Ordering::SeqCst) {
                None
            } else {
                Some(xray::test_node(
                    i,
                    p,
                    &services,
                    &cfg.test.check_url,
                    &cfg.test.main_echo,
                    &tcfg,
                ))
            }
        });

    // 3) registry update (skipped probes are not counted as failures)
    let now = now_iso();
    let mut sink = ProbeSink {
        reg: &mut reg,
        current: &current,
        up: Vec::new(),
        now: now.clone(),
        epoch_now,
    };
    for ((ident, proxy), res) in reachable.iter().zip(results) {
        let Some(res) = res else { continue };
        sink.record(ident, proxy, &res);
    }
    let up = std::mem::take(&mut sink.up);
    drop(sink);

    if stop.load(Ordering::SeqCst) {
        // Keep what was measured, publish nothing: the sweep is incomplete.
        reg.save(&data.join("registry.json"))?;
        crate::logging::warn("stopped: registry saved, artifacts not published");
        return Ok(Sweep::Stopped);
    }

    // 4) geo for entry and exit countries
    let mut ips: Vec<String> = Vec::new();
    for (_, p, _, exit_ip) in &up {
        if stop.load(Ordering::SeqCst) {
            break; // each resolve is bounded, the sum over hosts is not
        }
        ips.push(xray::resolve_ip(&p.server));
        ips.push(exit_ip.clone());
    }
    geo_lookup(&ips, &mut reg.geo, &cfg.geo_api, stop);
    if stop.load(Ordering::SeqCst) {
        // keep what was measured, publish nothing
        reg.save(&data.join("registry.json"))?;
        crate::logging::warn("stopped: registry saved, artifacts not published");
        return Ok(Sweep::Stopped);
    }

    // 5) names
    let all = services.len();
    let mut named_by_ident: BTreeMap<String, String> = BTreeMap::new();
    for (k, p, svcs, exit_ip) in &up {
        let entry_cc = reg
            .geo
            .get(&xray::resolve_ip(&p.server))
            .cloned()
            .unwrap_or_default();
        let exit_cc = reg.geo.get(exit_ip).cloned().unwrap_or_default();
        named_by_ident.insert(k.clone(), display_name(p, svcs, all, &entry_cc, &exit_cc));
    }

    // 6) persist the registry before publishing: a failed artifact write must
    // not throw away this sweep's probe results, counters and geo cache.
    let pruned = reg.prune(cfg.registry_keep_days, cfg.registry_max_fails, epoch_now);
    reg.save(&data.join("registry.json"))?;

    // 7) guards + publish one artifact per collection
    let mut published: BTreeMap<String, usize> = BTreeMap::new();
    // collections whose published artifact now matches this sweep
    let mut effective = 0usize;
    // collections that kept an older artifact, and why
    let mut kept: BTreeMap<String, String> = BTreeMap::new();
    for col in cfg.effective_collections() {
        let items: Vec<Proxy> = up
            .iter()
            .filter(|(_, p, _, _)| col.includes(p, &cfg.sources))
            .filter_map(|(k, p, _, _)| {
                let name = named_by_ident.get(k)?;
                let mut q = p.clone();
                q.name = Some(name.clone());
                Some(q)
            })
            .collect();
        published.insert(col.name.clone(), items.len());
        match publish_artifact(
            data,
            &col.name,
            items,
            cfg.test.max_nodes,
            cfg.artifact_history,
            &now,
        )? {
            PublishOutcome::KeptEmpty => {
                kept.insert(col.name.clone(), "empty".into());
                crate::logging::warn(&format!(
                    "collection {}: no working nodes - kept previous",
                    col.name
                ));
            }
            PublishOutcome::KeptShrunk { prev, next } => {
                kept.insert(col.name.clone(), format!("shrank {prev} -> {next}"));
                crate::logging::warn(&format!(
                    "collection {} shrank {} -> {} - kept previous",
                    col.name, prev, next
                ));
            }
            PublishOutcome::Unchanged => {
                effective += 1;
                crate::logging::debug(&format!("collection {}: unchanged", col.name));
            }
            PublishOutcome::Published(_) => effective += 1,
        }
    }
    let mut svc = BTreeMap::new();
    for (_, _, list, _) in &up {
        for s in list {
            *svc.entry(s.clone()).or_insert(0u32) += 1;
        }
    }
    let sources_path = data.join("sources.json");
    let sources_summary = std::fs::read_to_string(&sources_path)
        .ok()
        .and_then(|raw| serde_json::from_str::<serde_json::Value>(&raw).ok())
        .map(|v| {
            let list = v
                .get("sources")
                .and_then(|s| s.as_array())
                .cloned()
                .unwrap_or_default();
            let failed = list
                .iter()
                .filter(|s| s.get("failed").and_then(|f| f.as_bool()).unwrap_or(false))
                .count();
            // the sidecar is written by `build`, not by this sweep: without its
            // age, old source stats read as if they were just measured
            let age_sec = std::fs::metadata(&sources_path)
                .and_then(|m| m.modified())
                .ok()
                .and_then(|t| t.elapsed().ok())
                .map(|d| d.as_secs());
            json!({"total": list.len(), "failed": failed, "age_sec": age_sec})
        })
        .unwrap_or(json!(null));
    // `ok` is what monitoring needs: a green /health only means the process is
    // up, and a sweep that publishes nothing (or keeps an old artifact) for
    // weeks would otherwise look healthy.
    let ok = effective > 0 && kept.is_empty();
    let error: Option<String> = if effective == 0 {
        // the previous artifacts are kept; the operator must see this as a failure
        Some("nothing published - keeping previous artifacts".into())
    } else if !kept.is_empty() {
        Some(format!(
            "kept previous artifact for: {}",
            kept.keys().cloned().collect::<Vec<_>>().join(", ")
        ))
    } else {
        None
    };
    // both fields from one instant, the end of the sweep: epoch_now is the start
    // (retest priorities, prune), not the time the report describes
    let report_epoch = epoch_now + started.elapsed().as_secs();
    let report = json!({
        "checked_at": iso_from_secs(report_epoch as i64),
        "checked_at_epoch": report_epoch,
        "ok": ok,
        "error": error,
        "collections_kept": kept,
        "pool": current.len(),
        "retired_tested": retired_tested,
        "tested": reachable.len(),
        "up": up.len(),
        "services": svc,
        "sources": sources_summary,
        // candidates per collection before the guards, summed: `next()` on the
        // BTreeMap was just the alphabetically first collection. The real
        // per-collection numbers are in `collections`.
        "published": published.values().sum::<usize>(),
        "collections": published,
        "registry": reg.entries.len(),
        "pruned": pruned,
        "duration_sec": started.elapsed().as_secs(),
    });
    let _ = crate::fsutil::write_atomic(
        &data.join("report.json"),
        serde_json::to_string_pretty(&report).unwrap().as_bytes(),
    );
    crate::logging::info(&report.to_string());
    if effective == 0 {
        // the previous artifacts are kept; the operator must see this as a failure
        return Err("nothing published - keeping previous artifacts".into());
    }
    // a kept collection is reported through ok/error in the report, not as an
    // error here: the collections that did publish must stay served. The
    // outcome still says so, so `subd check` can exit non-zero.
    if kept.is_empty() {
        Ok(Sweep::Published)
    } else {
        Ok(Sweep::Partial)
    }
}

/// Record a failed sweep in report.json without losing the previous counters:
/// monitoring must not keep seeing the last successful sweep as current.
fn record_failure(data: &Path, error: &str) {
    let path = data.join("report.json");
    let mut report = std::fs::read_to_string(&path)
        .ok()
        .and_then(|raw| serde_json::from_str::<serde_json::Value>(&raw).ok())
        .unwrap_or_else(|| json!({}));
    if let Some(obj) = report.as_object_mut() {
        obj.insert("ok".into(), json!(false));
        obj.insert("error".into(), json!(error));
        obj.insert("checked_at".into(), json!(now_iso()));
        obj.insert(
            "checked_at_epoch".into(),
            json!(
                SystemTime::now()
                    .duration_since(UNIX_EPOCH)
                    .map(|d| d.as_secs())
                    .unwrap_or(0)
            ),
        );
    }
    let _ = crate::fsutil::write_atomic(
        &path,
        serde_json::to_string_pretty(&report).unwrap().as_bytes(),
    );
}

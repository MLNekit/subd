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
use std::sync::atomic::{AtomicUsize, Ordering};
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

/// Run `f` over the items with a fixed number of worker threads.
pub fn parallel_map<T: Sync, R: Send>(
    items: &[T],
    workers: usize,
    f: impl Fn(usize, &T) -> R + Sync,
) -> Vec<R> {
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
                    results.lock().unwrap()[i] = Some(r);
                }
            });
        }
    });
    results
        .into_inner()
        .unwrap()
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
        "все".to_string()
    } else {
        short_list(services, 6)
    };
    format!("{} | {}", head, tail)
}

fn geo_lookup(ips: &[String], cache: &mut BTreeMap<String, String>, api: &str) {
    let missing: Vec<String> = ips
        .iter()
        .filter(|ip| !ip.is_empty() && !cache.get(*ip).map(|v| !v.is_empty()).unwrap_or(false))
        .cloned()
        .collect::<HashSet<_>>()
        .into_iter()
        .collect();
    for chunk in missing.chunks(100) {
        let body = serde_json::to_string(chunk).unwrap();
        let Ok(resp) = ureq::post(api)
            .timeout(Duration::from_secs(30))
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

pub fn history_name(collection: &str, iso: &str) -> String {
    format!("{}.{}.json", collection, iso.replace(':', "-"))
}

/// Keep at most `keep` historical artifacts (`<collection>.<stamp>.json`).
pub fn prune_history(data: &Path, collection: &str, keep: usize) {
    let Ok(rd) = std::fs::read_dir(data) else {
        return;
    };
    let prefix = format!("{collection}.");
    let current = format!("{collection}.json");
    let mut files: Vec<std::path::PathBuf> = rd
        .flatten()
        .filter(|e| {
            let n = e.file_name().to_string_lossy().to_string();
            n != current && n.starts_with(&prefix) && n.ends_with(".json")
        })
        .map(|e| e.path())
        .collect();
    files.sort();
    if files.len() > keep {
        for f in &files[..files.len() - keep] {
            let _ = std::fs::remove_file(f);
        }
    }
}

pub fn check(cfg: &Config) -> Result<(), String> {
    let data = Path::new(&cfg.data_dir);
    let started = Instant::now();
    let pool: Vec<Proxy> = serde_json::from_str(
        &std::fs::read_to_string(data.join("pool.json")).map_err(|e| e.to_string())?,
    )
    .map_err(|e| e.to_string())?;
    let mut reg = Registry::load(&data.join("registry.json"));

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
    let mut retired_tested = 0usize;
    for (k, e) in &reg.entries {
        if current.contains_key(k) || e.fails > RETIRED_MAX_FAILS {
            continue;
        }
        let Some(p) = &e.proxy else { continue };
        let Some(prio) = retest_priority(e, epoch_now) else {
            continue;
        };
        plan.push((prio, e.last_epoch, k.clone(), p.clone()));
        retired_tested += 1;
    }
    plan.sort_by_key(|(prio, last, _, _)| (*prio, *last));
    let targets: Vec<(String, Proxy)> = plan.into_iter().map(|(_, _, k, p)| (k, p)).collect();

    // 1) fast TCP pre-check (parallel: blocking connects in many threads)
    let pre: Vec<bool> = parallel_map(&targets, 64, |_, (_, p)| {
        xray::tcp_open(p, Duration::from_secs(2))
    });
    let reachable: Vec<(String, Proxy)> = targets
        .into_iter()
        .zip(pre)
        .filter(|(_, ok)| *ok)
        .map(|(t, _)| t)
        .collect();

    // 2) probe through Xray
    let tcfg = TestCfg {
        xray_bin: cfg.test.xray_bin.clone(),
        timeout_sec: cfg.test.timeout_sec,
        work_dir: cfg.data_dir.clone(),
    };
    let services: Vec<(String, String)> = cfg
        .services
        .iter()
        .map(|s| (s.name.clone(), s.url.clone()))
        .collect();
    let results = parallel_map(&reachable, cfg.test.workers, |i, (_, p)| {
        xray::test_node(
            i,
            p,
            &services,
            &cfg.test.check_url,
            &cfg.test.main_echo,
            &tcfg,
        )
    });

    // 3) registry update
    let now = now_iso();
    let mut up: Vec<(String, Proxy, Vec<String>, String)> = Vec::new();
    for ((ident, proxy), res) in reachable.iter().zip(results) {
        let e = reg.entries.entry(ident.clone()).or_default();
        if e.first.is_empty() {
            e.first = now.clone();
        }
        e.last_test = now.clone();
        e.last_epoch = epoch_now;
        if let Some(cur) = current.get(ident) {
            e.proxy = Some(cur.clone());
            e.last_seen = now.clone();
        }
        if res.dead {
            e.fails += 1;
            e.services.clear();
        } else {
            e.wins += 1;
            e.fails = 0;
            e.services = res.services.clone();
            e.latency = res.latency_ms;
            e.routing = Some(json!({"main_exit": res.main_exit}));
            up.push((ident.clone(), proxy.clone(), res.services, res.main_exit));
        }
    }

    // 4) geo for entry and exit countries
    let mut ips: Vec<String> = Vec::new();
    for (_, p, _, exit_ip) in &up {
        ips.push(xray::resolve_ip(&p.server));
        ips.push(exit_ip.clone());
    }
    geo_lookup(&ips, &mut reg.geo, &cfg.geo_api);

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

    // 6) guards + publish one artifact per collection
    let mut published: BTreeMap<String, usize> = BTreeMap::new();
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
        let art_path = data.join(format!("{}.json", col.name));
        let prev = std::fs::read_to_string(&art_path)
            .ok()
            .and_then(|s| serde_json::from_str::<Vec<Proxy>>(&s).ok())
            .map(|v| v.len())
            .unwrap_or(0);
        if items.is_empty() {
            crate::logging::warn(&format!(
                "collection {}: no working nodes - kept previous",
                col.name
            ));
            continue;
        }
        if prev >= 20 && items.len() * 10 < prev * 3 {
            crate::logging::warn(&format!(
                "collection {} shrank {} -> {} - kept previous",
                col.name,
                prev,
                items.len()
            ));
            continue;
        }
        if cfg.artifact_history > 0 && art_path.exists() {
            let hist = data.join(history_name(&col.name, &now));
            let _ = std::fs::copy(&art_path, &hist);
            prune_history(data, &col.name, cfg.artifact_history);
        }
        crate::fsutil::write_atomic(&art_path, serde_json::to_string(&items).unwrap().as_bytes())
            .map_err(|e| e.to_string())?;
    }
    if published.values().all(|n| *n == 0) {
        return Err("no working nodes - keeping previous artifacts".into());
    }
    let pruned = reg.prune(cfg.registry_keep_days, cfg.registry_max_fails, epoch_now);
    reg.save(&data.join("registry.json"));

    let mut svc = BTreeMap::new();
    for (_, _, list, _) in &up {
        for s in list {
            *svc.entry(s.clone()).or_insert(0u32) += 1;
        }
    }
    let sources_summary = std::fs::read_to_string(data.join("sources.json"))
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
            json!({"total": list.len(), "failed": failed})
        })
        .unwrap_or(json!(null));
    let report = json!({
        "checked_at": now,
        "checked_at_epoch": epoch_now,
        "pool": current.len(),
        "retired_tested": retired_tested,
        "tested": reachable.len(),
        "up": up.len(),
        "services": svc,
        "sources": sources_summary,
        "published": published.values().next().copied().unwrap_or(0),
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
    Ok(())
}

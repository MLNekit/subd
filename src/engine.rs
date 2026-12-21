//! Reusable engine operations behind the CLI and the UI.

use crate::config::Config;
use crate::model::Proxy;
use crate::{check, format, fsutil, logging, parse, registry, xray};
use std::collections::HashSet;
use std::path::PathBuf;
use std::time::Duration;

fn fetch(url: &str) -> Result<String, String> {
    let resp = ureq::get(url)
        .timeout(Duration::from_secs(30))
        .call()
        .map_err(|e| e.to_string())?;
    resp.into_string().map_err(|e| e.to_string())
}

/// Fetch every source, parse, apply the pool policy and write `pool.json`
/// plus the `sources.json` sidecar.
pub fn build(cfg: &Config) {
    let mut all: Vec<Proxy> = Vec::new();
    let mut source_stats: Vec<serde_json::Value> = Vec::new();
    for s in &cfg.sources {
        match fetch(&s.url) {
            Ok(body) => {
                let mut parsed = parse::parse_source(&body);
                for p in &mut parsed {
                    p.source = Some(s.name.clone());
                }
                logging::debug(&format!(
                    "{:<20} {:>5} parsed  ({} bytes)",
                    s.name,
                    parsed.len(),
                    body.len()
                ));
                source_stats.push(serde_json::json!(
                    {"name": s.name, "parsed": parsed.len(), "failed": false}));
                all.extend(parsed);
            }
            Err(e) => {
                logging::warn(&format!("{:<20} FAILED: {}", s.name, e));
                source_stats.push(serde_json::json!(
                    {"name": s.name, "parsed": 0, "failed": true}));
            }
        }
    }
    let total = all.len();
    let secure: Vec<Proxy> = all.into_iter().filter(Proxy::is_secure).collect();
    let secure_count = secure.len();
    let mut seen = HashSet::new();
    let dedup: Vec<Proxy> = secure
        .into_iter()
        .filter(|p| seen.insert(p.ident()))
        .collect();
    logging::info(&format!(
        "pool: total {} | secure {} | unique {}",
        total,
        secure_count,
        dedup.len()
    ));
    let dir = PathBuf::from(&cfg.data_dir);
    std::fs::create_dir_all(&dir).ok();
    let out = dir.join("pool.json");
    let _ = fsutil::write_atomic(&out, serde_json::to_string(&dedup).unwrap().as_bytes());
    let sidecar = serde_json::json!({"pool_unique": dedup.len(), "sources": source_stats});
    let _ = fsutil::write_atomic(&dir.join("sources.json"), sidecar.to_string().as_bytes());
    logging::debug(&format!("written {}", out.display()));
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
            black_box(xray::config(black_box(p), 10000));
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
    match std::fs::read_to_string(&pool_path)
        .ok()
        .and_then(|raw| serde_json::from_str::<Vec<Proxy>>(&raw).ok())
    {
        Some(pool) => bench(&pool),
        None => format!(
            "no pool at {} - run `subd build` first\n",
            pool_path.display()
        ),
    }
}

/// Human summary of the last sweep, the registry and the artifact.
pub fn status(cfg_path: &str, cfg: &Config) -> String {
    let data = std::path::Path::new(&cfg.data_dir);
    let mut out = format!("config:   {cfg_path}\ndata_dir: {}\n", cfg.data_dir);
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
    let reg = registry::Registry::load(&data.join("registry.json"));
    let alive = reg.entries.values().filter(|e| e.fails == 0).count();
    out.push_str(&format!(
        "registry: {} nodes ({} without failures), {} geo entries\n",
        reg.entries.len(),
        alive,
        reg.geo.len()
    ));
    let artifact = data.join(format!("{}.json", cfg.collection));
    match std::fs::metadata(&artifact) {
        Ok(m) => out.push_str(&format!(
            "artifact: {} ({} bytes)\n",
            artifact.display(),
            m.len()
        )),
        Err(_) => out.push_str(&format!("artifact: {} missing\n", artifact.display())),
    }
    out
}

/// Is the Xray binary runnable? (absolute path or found on PATH)
pub fn check_binary(bin: &str) -> bool {
    if std::path::Path::new(bin).is_absolute() {
        return std::path::Path::new(bin).exists();
    }
    std::env::var_os("PATH")
        .map(|paths| {
            std::env::split_paths(&paths)
                .any(|d| d.join(bin).exists() || d.join(format!("{bin}.exe")).exists())
        })
        .unwrap_or(false)
}

/// Validate a config: prints effective settings and problems, returns an exit code.
pub fn validate(path: &str, cfg: &Config) -> i32 {
    let mut problems = Vec::new();
    if cfg.sources.is_empty() {
        problems.push("sources: empty list".to_string());
    }
    for s in &cfg.sources {
        if !s.url.starts_with("http://") && !s.url.starts_with("https://") {
            problems.push(format!("sources[{}]: url is not http(s)", s.name));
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
    if cfg.test.workers == 0 {
        problems.push("test.workers: must be > 0".to_string());
    }
    if let Some(tf) = &cfg.token_file {
        match std::fs::metadata(tf) {
            Ok(_md) => {
                #[cfg(unix)]
                {
                    use std::os::unix::fs::PermissionsExt;
                    if _md.permissions().mode() & 0o077 != 0 {
                        problems.push(format!("token_file {tf}: mode is not 600"));
                    }
                }
            }
            Err(e) => problems.push(format!("token_file {tf}: {e}")),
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
    println!("sources:     {}", cfg.sources.len());
    println!("services:    {}", cfg.services.len());
    println!(
        "formats:     {}",
        cfg.formats.keys().cloned().collect::<Vec<_>>().join(", ")
    );
    println!("interval_h:  {}", cfg.interval_hours);
    println!(
        "xray_bin:    {} (found: {})",
        cfg.test.xray_bin,
        check_binary(&cfg.test.xray_bin)
    );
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

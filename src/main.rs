//! subd - self-hosted subscription service for the VPN pool.
//!
//! One binary, one config file, one data directory:
//!   subd build [config]   fetch sources -> parse -> dedup -> pool.json
//!   subd check [config]   probe the pool, publish the working artifact
//!   subd serve [config]   HTTP server for the published artifact
//!   subd run   [config]   scheduler: build + check + serve

mod check;
mod format;
mod fsutil;
mod logging;
mod metrics;
mod model;
mod parse;
mod registry;
mod server;
mod xray;

#[cfg(test)]
mod tests;

use model::Proxy;
use std::collections::HashSet;
use std::path::PathBuf;
use std::time::Duration;

#[derive(serde::Deserialize)]
pub struct Config {
    pub sources: Vec<Source>,
    #[serde(default = "default_data_dir")]
    pub data_dir: String,
    #[serde(default = "default_listen")]
    pub listen: String,
    #[serde(default)]
    pub token_file: Option<String>,
    #[serde(default = "default_collection")]
    pub collection: String,
    #[serde(default = "default_services")]
    pub services: Vec<Service>,
    #[serde(default)]
    pub test: TestSettings,
    /// Several artifacts at once; when empty, `collection` is the single one.
    #[serde(default)]
    pub collections: Vec<CollectionCfg>,
    #[serde(default = "default_interval")]
    pub interval_hours: u64,
    /// Registry entries untested for this many days are dropped.
    #[serde(default = "d_keep_days")]
    pub registry_keep_days: u64,
    /// Registry entries with at least this many consecutive failures are dropped.
    #[serde(default = "d_max_fails")]
    pub registry_max_fails: u32,
    /// How many previous artifacts to keep as `<collection>.<stamp>.json` (0 = off).
    #[serde(default = "d_history")]
    pub artifact_history: usize,
    /// Client format routing: format name -> User-Agent substrings.
    #[serde(default = "default_formats")]
    pub formats: std::collections::BTreeMap<String, Vec<String>>,
    /// IP geolocation endpoint (batch POST of up to 100 IPs).
    #[serde(default = "d_geo")]
    pub geo_api: String,
}

#[derive(serde::Deserialize, Clone)]
pub struct Source {
    pub name: String,
    pub url: String,
    #[serde(default)]
    pub tags: Vec<String>,
}

#[derive(serde::Deserialize, Clone, Default)]
pub struct CollectionCfg {
    pub name: String,
    #[serde(default)]
    pub tags: Vec<String>,
    #[serde(default)]
    pub sources: Vec<String>,
}

impl CollectionCfg {
    /// A proxy belongs to the collection when no filter is set, or when its
    /// source is listed by name or carries one of the collection's tags.
    pub fn includes(&self, p: &Proxy, sources: &[Source]) -> bool {
        if self.tags.is_empty() && self.sources.is_empty() {
            return true;
        }
        let Some(src) = &p.source else {
            return false;
        };
        if self.sources.iter().any(|s| s == src) {
            return true;
        }
        sources
            .iter()
            .find(|s| &s.name == src)
            .map(|s| s.tags.iter().any(|t| self.tags.contains(t)))
            .unwrap_or(false)
    }
}

#[derive(serde::Deserialize)]
pub struct Service {
    pub name: String,
    pub url: String,
}

#[derive(serde::Deserialize)]
pub struct TestSettings {
    #[serde(default = "d_workers")]
    pub workers: usize,
    #[serde(default = "d_timeout")]
    pub timeout_sec: u64,
    #[serde(default = "d_xray")]
    pub xray_bin: String,
    #[serde(default = "d_check_url")]
    pub check_url: String,
    #[serde(default = "d_main_echo")]
    pub main_echo: String,
}

impl Default for TestSettings {
    fn default() -> Self {
        TestSettings {
            workers: d_workers(),
            timeout_sec: d_timeout(),
            xray_bin: d_xray(),
            check_url: d_check_url(),
            main_echo: d_main_echo(),
        }
    }
}

fn default_data_dir() -> String {
    "data".into()
}

fn default_listen() -> String {
    "127.0.0.1:18081".into()
}

fn default_collection() -> String {
    "all-open-whitelist".into()
}

fn default_interval() -> u64 {
    12
}

fn d_keep_days() -> u64 {
    30
}

fn d_max_fails() -> u32 {
    100
}

fn d_history() -> usize {
    20
}

impl Config {
    /// Configured collections; a single implicit one from `collection` otherwise.
    pub fn effective_collections(&self) -> Vec<CollectionCfg> {
        if self.collections.is_empty() {
            vec![CollectionCfg {
                name: self.collection.clone(),
                tags: vec![],
                sources: vec![],
            }]
        } else {
            self.collections.clone()
        }
    }
}

fn d_workers() -> usize {
    8
}

fn d_timeout() -> u64 {
    4
}

fn d_xray() -> String {
    "xray".into()
}

fn d_check_url() -> String {
    "http://cp.cloudflare.com/generate_204".into()
}

fn d_main_echo() -> String {
    "https://ipinfo.io/json".into()
}

fn d_geo() -> String {
    "http://ip-api.com/batch".into()
}

fn default_formats() -> std::collections::BTreeMap<String, Vec<String>> {
    let mut m = std::collections::BTreeMap::new();
    m.insert(
        "clash".into(),
        vec![
            "clash".into(),
            "mihomo".into(),
            "stash".into(),
            "meta".into(),
        ],
    );
    m.insert(
        "singbox".into(),
        vec![
            "sing-box".into(),
            "singbox".into(),
            "sfa/".into(),
            "sfi/".into(),
        ],
    );
    m.insert("json".into(), vec!["hiddify".into()]);
    m.insert(
        "b64".into(),
        vec!["exclave".into(), "v2rayng".into(), "shadowrocket".into()],
    );
    m
}

fn default_services() -> Vec<Service> {
    let pairs = [
        ("YouTube", "https://www.youtube.com/"),
        ("Google", "https://www.google.com/generate_204"),
        ("Telegram", "https://web.telegram.org/"),
        ("Meta", "https://www.instagram.com/"),
        ("Discord", "https://discord.com/"),
        ("X", "https://x.com/"),
        ("TikTok", "https://www.tiktok.com/"),
        ("AI", "https://chatgpt.com/"),
        ("Медиа", "https://www.netflix.com/"),
        ("Игры", "https://store.steampowered.com/"),
        ("GitHub", "https://github.com/"),
    ];
    pairs
        .iter()
        .map(|(name, url)| Service {
            name: name.to_string(),
            url: url.to_string(),
        })
        .collect()
}

fn main() {
    let args: Vec<String> = std::env::args().collect();
    let cmd = args.get(1).map(String::as_str).unwrap_or("help");
    let cfg = args
        .get(2)
        .map(String::as_str)
        .unwrap_or("subd/config.json");
    match cmd {
        "build" => build(cfg),
        "check" => {
            let cfg = load_config(cfg);
            if let Err(e) = check::check(&cfg) {
                logging::error(&format!("check: {e}"));
                std::process::exit(1);
            }
        }
        "serve" => serve_cmd(cfg),
        "run" => run(cfg),
        "validate" => std::process::exit(validate_cmd(cfg)),
        "status" => status_cmd(cfg),
        "bench" => bench_cmd(cfg),
        _ => {
            eprintln!("usage: subd build|check|serve|run|validate [config]");
            std::process::exit(2);
        }
    }
}

static STOP: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);

pub fn stop_requested() -> bool {
    STOP.load(std::sync::atomic::Ordering::SeqCst)
}

fn bench_cmd(cfg_path: &str) {
    let cfg = load_config(cfg_path);
    let pool_path = std::path::Path::new(&cfg.data_dir).join("pool.json");
    let pool: Vec<Proxy> = match std::fs::read_to_string(&pool_path)
        .ok()
        .and_then(|raw| serde_json::from_str(&raw).ok())
    {
        Some(p) => p,
        None => {
            logging::error(&format!(
                "no pool at {} - run `subd build` first",
                pool_path.display()
            ));
            std::process::exit(1);
        }
    };
    print!("{}", bench(&pool));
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

    let t = Instant::now();
    for _ in 0..iters {
        black_box(format::to_b64(black_box(pool)));
    }
    out.push_str(&format!(
        "format b64          {:>8.1} ms/iter\n",
        t.elapsed().as_secs_f64() * 1000.0 / iters as f64
    ));
    let t = Instant::now();
    for _ in 0..iters {
        black_box(format::to_clash(black_box(pool)));
    }
    out.push_str(&format!(
        "format clash        {:>8.1} ms/iter\n",
        t.elapsed().as_secs_f64() * 1000.0 / iters as f64
    ));
    let t = Instant::now();
    for _ in 0..iters {
        black_box(format::to_singbox(black_box(pool)));
    }
    out.push_str(&format!(
        "format singbox     {:>8.1} ms/iter\n",
        t.elapsed().as_secs_f64() * 1000.0 / iters as f64
    ));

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

fn status_cmd(cfg_path: &str) {
    let cfg = load_config(cfg_path);
    let data = std::path::Path::new(&cfg.data_dir);
    println!("config:   {cfg_path}");
    println!("data_dir: {}", cfg.data_dir);
    match std::fs::read_to_string(data.join("report.json")) {
        Ok(raw) => match serde_json::from_str::<serde_json::Value>(&raw) {
            Ok(v) => println!(
                "last sweep: {}",
                serde_json::to_string_pretty(&v).unwrap_or_default()
            ),
            Err(_) => println!("last sweep: report.json is unreadable"),
        },
        Err(_) => println!("last sweep: no report yet"),
    }
    let reg = registry::Registry::load(&data.join("registry.json"));
    let alive = reg.entries.values().filter(|e| e.fails == 0).count();
    println!(
        "registry: {} nodes ({} without failures), {} geo entries",
        reg.entries.len(),
        alive,
        reg.geo.len()
    );
    let artifact = data.join(format!("{}.json", cfg.collection));
    match std::fs::metadata(&artifact) {
        Ok(m) => println!("artifact: {} ({} bytes)", artifact.display(), m.len()),
        Err(_) => println!("artifact: {} missing", artifact.display()),
    }
}

fn validate_cmd(path: &str) -> i32 {
    let cfg = match load_config_result(path) {
        Ok(c) => c,
        Err(e) => {
            eprintln!("error: {e}");
            return 1;
        }
    };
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

fn check_binary(bin: &str) -> bool {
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

fn load_config(path: &str) -> Config {
    load_config_result(path).unwrap_or_else(|e| panic!("{e}"))
}

fn load_config_result(path: &str) -> Result<Config, String> {
    let raw = std::fs::read_to_string(path).map_err(|e| format!("cannot read {path}: {e}"))?;
    serde_json::from_str(&raw).map_err(|e| format!("bad config {path}: {e}"))
}

fn read_token(cfg: &Config) -> Option<String> {
    cfg.token_file
        .as_ref()
        .and_then(|p| std::fs::read_to_string(p).ok())
        .map(|s| s.trim().to_string())
}

fn serve_cmd(cfg_path: &str) {
    let cfg = load_config(cfg_path);
    let token = read_token(&cfg);
    server::serve(server::ServerCfg {
        listen: cfg.listen,
        data_dir: cfg.data_dir,
        token,
        formats: cfg.formats,
    });
}

fn run(cfg_path: &str) {
    let cfg = load_config(cfg_path);
    let s_cfg = server::ServerCfg {
        listen: cfg.listen.clone(),
        data_dir: cfg.data_dir.clone(),
        token: read_token(&cfg),
        formats: cfg.formats.clone(),
    };
    std::thread::spawn(move || server::serve(s_cfg));
    let _ = ctrlc::set_handler(|| {
        STOP.store(true, std::sync::atomic::Ordering::SeqCst);
    });
    while !stop_requested() {
        let cfg = load_config(cfg_path);
        logging::info(&format!("=== cycle {} ===", check::now_iso()));
        build(cfg_path);
        if let Err(e) = check::check(&cfg) {
            logging::error(&format!("check: {e}"));
        }
        let secs = cfg.interval_hours.max(1) * 3600;
        let mut waited = 0;
        while waited < secs && !stop_requested() {
            std::thread::sleep(Duration::from_secs(1));
            waited += 1;
        }
    }
    logging::info("stop requested, exiting");
}

fn fetch(url: &str) -> Result<String, String> {
    let resp = ureq::get(url)
        .timeout(Duration::from_secs(30))
        .call()
        .map_err(|e| e.to_string())?;
    resp.into_string().map_err(|e| e.to_string())
}

fn build(cfg_path: &str) {
    let cfg = load_config(cfg_path);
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

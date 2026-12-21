//! subd - self-hosted subscription service for the VPN pool.
//!
//! One binary, one config file, one data directory:
//!   subd build [config]   fetch sources -> parse -> dedup -> pool.json
//!   subd check [config]   probe the pool, publish the working artifact
//!   subd serve [config]   HTTP server for the published artifact
//!   subd run   [config]   scheduler: build + check + serve

mod check;
mod format;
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
    #[serde(default = "default_interval")]
    pub interval_hours: u64,
    /// Client format routing: format name -> User-Agent substrings.
    #[serde(default = "default_formats")]
    pub formats: std::collections::BTreeMap<String, Vec<String>>,
    /// IP geolocation endpoint (batch POST of up to 100 IPs).
    #[serde(default = "d_geo")]
    pub geo_api: String,
}

#[derive(serde::Deserialize)]
pub struct Source {
    pub name: String,
    pub url: String,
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
                eprintln!("check: {e}");
                std::process::exit(1);
            }
        }
        "serve" => serve_cmd(cfg),
        "run" => run(cfg),
        _ => {
            eprintln!("usage: subd build|check|serve|run [config]");
            std::process::exit(2);
        }
    }
}

fn load_config(path: &str) -> Config {
    let raw = std::fs::read_to_string(path).unwrap_or_else(|e| panic!("cannot read {path}: {e}"));
    serde_json::from_str(&raw).unwrap_or_else(|e| panic!("bad config {path}: {e}"))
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
    loop {
        let cfg = load_config(cfg_path);
        println!("=== cycle {} ===", check::now_iso());
        build(cfg_path);
        if let Err(e) = check::check(&cfg) {
            eprintln!("check: {e}");
        }
        std::thread::sleep(Duration::from_secs(cfg.interval_hours.max(1) * 3600));
    }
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
    for s in &cfg.sources {
        match fetch(&s.url) {
            Ok(body) => {
                let parsed = parse::parse_source(&body);
                println!(
                    "{:<20} {:>5} parsed  ({} bytes)",
                    s.name,
                    parsed.len(),
                    body.len()
                );
                all.extend(parsed);
            }
            Err(e) => println!("{:<20} FAILED: {}", s.name, e),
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
    println!(
        "total {} | secure {} | unique {}",
        total,
        secure_count,
        dedup.len()
    );
    let dir = PathBuf::from(&cfg.data_dir);
    std::fs::create_dir_all(&dir).ok();
    let out = dir.join("pool.json");
    std::fs::write(&out, serde_json::to_string(&dedup).unwrap()).unwrap();
    println!("written {}", out.display());
}

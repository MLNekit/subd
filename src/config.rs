//! Configuration model and loading.

use crate::model::Proxy;
use std::collections::BTreeMap;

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
    pub formats: BTreeMap<String, Vec<String>>,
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

/// Load a config file, panicking with a readable message (CLI entry points).
pub fn load(path: &str) -> Config {
    load_result(path).unwrap_or_else(|e| panic!("{e}"))
}

/// Load a config file, returning the error as text (UI / `validate`).
pub fn load_result(path: &str) -> Result<Config, String> {
    let raw = std::fs::read_to_string(path).map_err(|e| format!("cannot read {path}: {e}"))?;
    serde_json::from_str(&raw).map_err(|e| format!("bad config {path}: {e}"))
}

/// Share token from `token_file`, trimmed. Never logged.
pub fn read_token(cfg: &Config) -> Option<String> {
    cfg.token_file
        .as_ref()
        .and_then(|p| std::fs::read_to_string(p).ok())
        .map(|s| s.trim().to_string())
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

fn default_formats() -> BTreeMap<String, Vec<String>> {
    let mut m = BTreeMap::new();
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

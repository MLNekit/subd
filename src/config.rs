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
    /// How many backups to keep under `<data_dir>/backups` after a backup
    /// (0 = keep all).
    #[serde(default)]
    pub backup_keep: usize,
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

/// Files in the data directory that are state, never published artifacts.
pub const RESERVED_DATA_FILES: &[&str] = &["registry", "pool", "sources", "report"];

/// Is `n` one of the private data file names? Case-insensitive: NTFS and the
/// default macOS filesystem are, so `Registry.json` *is* `registry.json` there.
pub fn is_reserved_data_name(n: &str) -> bool {
    RESERVED_DATA_FILES
        .iter()
        .any(|r| n.eq_ignore_ascii_case(r))
}

/// `<YYYY-MM-DDTHH-MM-SSZ>` - the stamp in artifact history file names.
pub fn is_history_stamp(s: &str) -> bool {
    let b = s.as_bytes();
    b.len() == 20
        && b[19] == b'Z'
        && b.iter().enumerate().all(|(i, c)| match i {
            4 | 7 | 13 | 16 => *c == b'-',
            10 => *c == b'T',
            19 => true,
            _ => c.is_ascii_digit(),
        })
}

/// Windows reserves device names (CON, NUL, COM1, ...) as file names, with any
/// extension: `con.json` is the console device.
pub(crate) fn is_windows_device(n: &str) -> bool {
    // Win32 drops trailing spaces and dots of the stem: "NUL .json" opens the
    // NUL device (verified on Windows: the write succeeds, no file appears)
    let stem = n
        .split('.')
        .next()
        .unwrap_or(n)
        .trim_end_matches([' ', '.'])
        .to_ascii_uppercase();
    matches!(
        stem.as_str(),
        "CON" | "PRN" | "AUX" | "NUL" | "CONIN$" | "CONOUT$"
    ) || (stem.len() == 4
        && (stem.starts_with("COM") || stem.starts_with("LPT"))
        // COM1..COM9 only: com0 is an ordinary name
        && matches!(stem.as_bytes()[3], b'1'..=b'9'))
}

impl CollectionCfg {
    /// Why this name cannot be used as an artifact file name, if it cannot.
    pub fn name_problem(&self) -> Option<String> {
        let n = &self.name;
        if n.is_empty() {
            return Some("collection: empty name".into());
        }
        // a control character (NUL!) truncates the path in Win32 APIs
        if n.chars().any(char::is_control)
            || n.contains('/')
            || n.contains('\\')
            || n.contains(':')
            // Win32 forbids these in file names
            || n.contains(['*', '?', '<', '>', '|', '"'])
            || n.contains("..")
            || n.ends_with('.')
            || n.ends_with(' ')
        {
            return Some(format!(
                "collection {n}: name must be a single portable file name"
            ));
        }
        if is_reserved_data_name(n) {
            return Some(format!("collection {n}: reserved data file name"));
        }
        // internal files of the data dir: probe configs (`cfg_`, also removed
        // by the stale-file cleanup) and the backup manifest are never backed
        // up, so an artifact with one of these names would silently vanish
        // from every backup
        if n.starts_with('.') || n.starts_with("cfg_") || n == "manifest" {
            return Some(format!(
                "collection {n}: conflicts with an internal data file name"
            ));
        }
        if is_windows_device(n) {
            return Some(format!("collection {n}: reserved Windows device name"));
        }
        // would be mistaken for the history file of another collection
        // (case-insensitively: `...T00-00-00z` is the same file on NTFS/APFS)
        if let Some((_, stamp)) = n.rsplit_once('.')
            && is_history_stamp(&stamp.to_ascii_uppercase())
        {
            return Some(format!(
                "collection {n}: looks like an artifact history file name"
            ));
        }
        None
    }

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
    /// Probe at most this many nodes per sweep, highest retest priority first
    /// (0 = unlimited). For routers and phones where a full sweep is too slow.
    #[serde(default)]
    pub max_nodes: usize,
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
            max_nodes: 0,
            timeout_sec: d_timeout(),
            xray_bin: d_xray(),
            check_url: d_check_url(),
            main_echo: d_main_echo(),
        }
    }
}

impl TestSettings {
    /// Probe concurrency, clamped to a safe range: a config typo must not
    /// spawn thousands of Xray processes.
    pub fn worker_count(&self) -> usize {
        self.workers.clamp(1, 64)
    }

    /// Per-request timeout for the probe: `curl --max-time 0` disables the
    /// timeout (measured: it hung on a silent listener), so a config typo
    /// would leave a probe - and the data lock - held forever. 0 falls back to
    /// the default instead of a tiny value that would kill slow but live
    /// nodes; `validate` still reports 0 as a problem.
    pub fn probe_timeout(&self) -> u64 {
        if self.timeout_sec == 0 {
            d_timeout()
        } else {
            self.timeout_sec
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

/// Load a config file, exiting with a readable error (CLI entry points).
pub fn load(path: &str) -> Config {
    match load_result(path) {
        Ok(c) => c,
        Err(e) => {
            eprintln!("error: {e}");
            std::process::exit(1);
        }
    }
}

/// Reload a config for a running daemon into `cfg`: a broken file is logged
/// and the previous config is kept instead of dying on a bad edit. Only the
/// cheap structural checks run here (a daemon must not reject a config over a
/// detail, and `config_problems` writes a probe file): an empty source list or
/// an unusable collection name would leave the service dead, so they count as
/// broken.
/// The first unusable collection: a name that cannot be a file, or a duplicate
/// (case-insensitive: one file on Windows/macOS, so two collections would
/// overwrite each other's artifact). Used wherever collections are opened.
pub fn collections_problem(cfg: &Config) -> Option<String> {
    let cols = cfg.effective_collections();
    if let Some(problem) = cols.iter().find_map(|col| col.name_problem()) {
        return Some(problem);
    }
    let mut seen = std::collections::HashSet::new();
    for col in &cols {
        if !seen.insert(col.name.to_lowercase()) {
            return Some(format!("collection {}: duplicate name", col.name));
        }
    }
    None
}

/// The cheap structural problems a daemon cannot work with: an empty source
/// list and collection names that cannot be files. `config_problems` has the
/// full set, but it touches the data directory.
pub fn cheap_problem(cfg: &Config) -> Option<String> {
    if cfg.sources.is_empty() {
        return Some("sources: empty list".to_string());
    }
    // a duplicate name makes the second source unfilterable (includes takes
    // the first), sums its unique count into one row and emits two metrics
    // series with the same labels (Prometheus rejects the scrape)
    let mut seen_src = std::collections::HashSet::new();
    for s in &cfg.sources {
        if s.name.trim().is_empty() {
            return Some("source: empty name".to_string());
        }
        if !seen_src.insert(s.name.as_str()) {
            return Some(format!("source {}: duplicate name", s.name));
        }
    }
    if cfg.test.check_url.trim().is_empty() {
        return Some("test.check_url: empty".to_string());
    }
    let cols = cfg.effective_collections();
    if let Some(problem) = collections_problem(cfg) {
        return Some(problem);
    }
    // a filter that matches no source makes the collection permanently empty
    let known_sources: std::collections::HashSet<&str> =
        cfg.sources.iter().map(|s| s.name.as_str()).collect();
    let known_tags: std::collections::HashSet<&str> = cfg
        .sources
        .iter()
        .flat_map(|s| s.tags.iter().map(String::as_str))
        .collect();
    for col in &cols {
        let filtered = !col.sources.is_empty() || !col.tags.is_empty();
        let src_ok = col
            .sources
            .iter()
            .any(|s| known_sources.contains(s.as_str()));
        let tag_ok = col.tags.iter().any(|t| known_tags.contains(t.as_str()));
        if filtered && !src_ok && !tag_ok {
            return Some(format!(
                "collection {}: no source or tag filter matches a configured source",
                col.name
            ));
        }
    }
    None
}

/// Returns true when the reloaded config was applied.
pub fn reload_into(path: &str, cfg: &mut Config) -> bool {
    // the HTTP server captures these when it starts
    let before = (
        cfg.listen.clone(),
        cfg.data_dir.clone(),
        cfg.token_file.clone(),
        cfg.formats.clone(),
    );
    let result = load_result(path).and_then(|c| match cheap_problem(&c) {
        Some(p) => Err(p),
        None => Ok(c),
    });
    match result {
        Ok(mut c) => {
            // data_dir is restart-only like the server fields: the running
            // server keeps serving the old one, so the engine must keep
            // writing there too (a split state would serve stale artifacts)
            let data_dir_changed = before.1 != c.data_dir;
            c.data_dir = before.1.clone();
            *cfg = c;
            let changed: Vec<&str> = [
                ("listen", before.0 != cfg.listen),
                ("data_dir", data_dir_changed),
                ("token_file", before.2 != cfg.token_file),
                ("formats", before.3 != cfg.formats),
            ]
            .iter()
            .filter(|(_, changed)| *changed)
            .map(|(name, _)| *name)
            .collect();
            if !changed.is_empty() {
                crate::logging::warn(&format!(
                    "{} changed - restart subd to apply it to the server",
                    changed.join(", ")
                ));
            }
            true
        }
        Err(e) => {
            crate::logging::error(&format!("config: {e} - keeping the previous one"));
            false
        }
    }
}

/// Sleep up to `secs` for the next cycle, checking `stop` every second. Every
/// `check_every` seconds the config file is re-read when it changed; a config
/// that loads is applied and ends the wait early, so a fixed config is picked
/// up in seconds instead of after the whole interval. Returns true when a
/// reload ended the wait.
pub fn wait_reloading(
    path: &str,
    cfg: &mut Config,
    secs: u64,
    stop: &std::sync::atomic::AtomicBool,
    check_every: u64,
) -> bool {
    use std::sync::atomic::Ordering;
    // Compare content, not mtime: a checkout with preserved timestamps or a
    // coarse filesystem can keep the timestamp while the content changes.
    // Bounded like the initial load: the file may have grown since.
    let mut last = read_bounded(path).ok();
    let every = check_every.max(1);
    let mut waited = 0u64;
    while waited < secs && !stop.load(Ordering::SeqCst) {
        std::thread::sleep(std::time::Duration::from_secs(1));
        waited += 1;
        if !waited.is_multiple_of(every) {
            continue;
        }
        let now = read_bounded(path).ok();
        if now == last {
            continue;
        }
        // remember it: a still broken config is not retried every minute
        last = now;
        if reload_into(path, cfg) {
            crate::logging::info("config reloaded - starting the next cycle now");
            return true;
        }
    }
    false
}

/// A token file other users can read is a leaked bearer secret. Unix only:
/// Windows has no mode bits (an ACL check is out of scope). `validate` reports
/// it as a problem, the service as a warning.
#[cfg(unix)]
pub fn token_mode_problem(tf: &str) -> Option<String> {
    use std::os::unix::fs::PermissionsExt;
    let md = std::fs::metadata(tf).ok()?;
    (md.permissions().mode() & 0o077 != 0).then(|| format!("token_file {tf}: mode is not 600"))
}

#[cfg(not(unix))]
pub fn token_mode_problem(_tf: &str) -> Option<String> {
    None
}

/// Upper bound for a config file: it is hand-written JSON, so a multi-GB file
/// at this path is a mistake or an attack, not a config.
const MAX_CONFIG: u64 = 64 << 20;

/// Read a config file with a size cap. Also used for the UI's editable copy,
/// which is not a `Config` yet.
pub fn read_bounded(path: &str) -> Result<String, String> {
    use std::io::Read;
    let file = std::fs::File::open(path).map_err(|e| format!("cannot read {path}: {e}"))?;
    let len = file.metadata().map(|m| m.len()).unwrap_or(0);
    if len > MAX_CONFIG {
        return Err(format!("config {path} is too large ({len} bytes)"));
    }
    let mut raw = String::new();
    file.take(MAX_CONFIG + 1)
        .read_to_string(&mut raw)
        .map_err(|e| format!("cannot read {path}: {e}"))?;
    if raw.len() as u64 > MAX_CONFIG {
        return Err(format!("config {path} is too large ({} bytes)", raw.len()));
    }
    Ok(raw)
}

/// Load a config file, returning the error as text (UI / `validate`).
pub fn load_result(path: &str) -> Result<Config, String> {
    let raw = read_bounded(path)?;
    let cfg = serde_json::from_str(&raw).map_err(|e| format!("bad config {path}: {e}"))?;
    let unknown = unknown_keys(&raw);
    if !unknown.is_empty() {
        crate::logging::warn(&format!(
            "config {path}: unknown key(s) ignored: {}",
            unknown.join(", ")
        ));
    }
    Ok(cfg)
}

/// Top-level config keys this version understands.
const KNOWN_KEYS: &[&str] = &[
    "sources",
    "data_dir",
    "listen",
    "token_file",
    "collection",
    "services",
    "test",
    "collections",
    "interval_hours",
    "registry_keep_days",
    "registry_max_fails",
    "artifact_history",
    "backup_keep",
    "formats",
    "geo_api",
];

/// `test` keys this version understands.
const KNOWN_TEST_KEYS: &[&str] = &[
    "workers",
    "max_nodes",
    "timeout_sec",
    "xray_bin",
    "check_url",
    "main_echo",
];

/// Keys of the objects inside the top-level arrays.
const KNOWN_SOURCE_KEYS: &[&str] = &["name", "url", "tags"];
const KNOWN_COLLECTION_KEYS: &[&str] = &["name", "tags", "sources"];
const KNOWN_SERVICE_KEYS: &[&str] = &["name", "url"];

/// Append the unknown keys of every object in `list` as `prefix[i].key`.
fn unknown_in(
    list: Option<&serde_json::Value>,
    keys: &[&str],
    prefix: &str,
    out: &mut Vec<String>,
) {
    let Some(items) = list.and_then(|l| l.as_array()) else {
        return;
    };
    for (i, item) in items.iter().enumerate() {
        let Some(obj) = item.as_object() else {
            continue;
        };
        for k in obj.keys() {
            if !keys.contains(&k.as_str()) {
                out.push(format!("{prefix}[{i}].{k}"));
            }
        }
    }
}

/// Keys of a raw config this version does not understand. A typo (`token_fil`
/// for `token_file`) otherwise changes behaviour silently - the service would
/// be public with no diagnostic. They are reported, never rejected: an older
/// binary must still read a newer config.
pub fn unknown_keys(raw: &str) -> Vec<String> {
    let Ok(v) = serde_json::from_str::<serde_json::Value>(raw) else {
        return Vec::new();
    };
    let Some(obj) = v.as_object() else {
        return Vec::new();
    };
    let mut out: Vec<String> = obj
        .keys()
        .filter(|k| !KNOWN_KEYS.contains(&k.as_str()))
        .cloned()
        .collect();
    if let Some(test) = obj.get("test").and_then(|t| t.as_object()) {
        out.extend(
            test.keys()
                .filter(|k| !KNOWN_TEST_KEYS.contains(&k.as_str()))
                .map(|k| format!("test.{k}")),
        );
    }
    unknown_in(obj.get("sources"), KNOWN_SOURCE_KEYS, "sources", &mut out);
    unknown_in(
        obj.get("collections"),
        KNOWN_COLLECTION_KEYS,
        "collections",
        &mut out,
    );
    unknown_in(
        obj.get("services"),
        KNOWN_SERVICE_KEYS,
        "services",
        &mut out,
    );
    out
}

/// Share token from `token_file`, trimmed. Never logged.
///
/// `Ok(None)` when no token file is configured. A configured but unreadable
/// or empty file is an error: silently serving without a token would make the
/// service public.
pub fn read_token(cfg: &Config) -> Result<Option<String>, String> {
    let Some(path) = &cfg.token_file else {
        return Ok(None);
    };
    let raw = std::fs::read_to_string(path).map_err(|e| format!("token_file {path}: {e}"))?;
    let token = raw.trim().to_string();
    if token.is_empty() {
        return Err(format!("token_file {path}: empty token"));
    }
    Ok(Some(token))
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
        ("Media", "https://www.netflix.com/"),
        ("Games", "https://store.steampowered.com/"),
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

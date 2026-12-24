//! Xray outbound generation and node probing.
//!
//! A node is tested by starting a short-lived Xray process with a SOCKS inbound
//! and one outbound, then issuing curl requests through it.

use crate::model::Proxy;
use serde_json::{Map, Value, json};
use std::net::TcpStream;
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

/// The oldest Xray this outbound generation works with: the flat `settings`
/// form was added in 25.10.15, and the nested one was removed in 26.12.22, so
/// older binaries reject every probe and would mark every node dead.
pub const MIN_VERSION: (u64, u64, u64) = (25, 10, 15);

/// Parse the first line of `xray version`, e.g.
/// `Xray 26.12.22 (Xray, Penetrates Everything.) cb0b20e (go1.27.5 ...)`.
pub fn parse_xray_version(text: &str) -> Option<(u64, u64, u64)> {
    let v = text.lines().next()?.split_whitespace().nth(1)?;
    let mut parts = v.split('.');
    let mut num = || parts.next()?.parse::<u64>().ok();
    Some((num()?, num()?, num()?))
}

/// Run a command and return its stdout, or None when it fails or outlives
/// `limit` (it is killed then): a wrapper that hangs must not hold the sweep.
pub(crate) fn output_within(mut cmd: Command, limit: Duration) -> Option<String> {
    let mut child = cmd
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .ok()?;
    // Drain the pipe while polling: a chatty child blocks on a full one and
    // would never exit (a wrapper is explicitly supported).
    let mut pipe = child.stdout.take()?;
    let reader = std::thread::spawn(move || {
        use std::io::Read;
        let mut buf = Vec::new();
        let _ = pipe.read_to_end(&mut buf);
        buf
    });
    let deadline = Instant::now() + limit;
    loop {
        match child.try_wait() {
            Ok(Some(_)) => break,
            Ok(None) if Instant::now() < deadline => {
                std::thread::sleep(Duration::from_millis(20));
            }
            _ => {
                let _ = child.kill();
                let _ = child.wait();
                // no join: a grandchild may hold the pipe open, and the reader
                // would block past the deadline (it ends with the process)
                drop(reader);
                return None;
            }
        }
    }
    let _ = child.wait();
    let buf = reader.join().ok()?;
    Some(String::from_utf8_lossy(&buf).into_owned())
}

/// The version of the configured binary, or None when it cannot be run or
/// understood (a wrapper script, a test double): the caller must not refuse.
pub fn xray_version(bin: &str) -> Option<(u64, u64, u64)> {
    let mut cmd = Command::new(bin);
    cmd.arg("version");
    // generous: a wrapper may be slow to start on a loaded machine, and this
    // only bounds a hang
    parse_xray_version(&output_within(cmd, Duration::from_secs(10))?)
}

#[derive(Clone)]
pub struct TestCfg {
    pub xray_bin: String,
    pub timeout_sec: u64,
    pub work_dir: String,
}

pub struct NodeResult {
    pub services: Vec<String>,
    pub main_exit: String,
    pub latency_ms: u64,
    pub dead: bool,
}

fn tls_settings(p: &Proxy) -> Value {
    // No `allowInsecure`: Xray 26.12.22 removed it (pinnedPeerCertSha256 /
    // verifyPeerCertByName). A skip-verify node is excluded by the pool policy
    // anyway; with a bad certificate its probe simply fails.
    json!({
        "serverName": p.sni.clone().or(Some(p.server.clone())).unwrap_or_default(),
        "fingerprint": p.fingerprint.clone().filter(|f| !f.is_empty()).unwrap_or_else(|| "chrome".into()),
        "alpn": p.alpn,
    })
}

fn reality_settings(p: &Proxy) -> Value {
    let r = p.reality.clone().unwrap_or_default();
    json!({
        "show": false,
        "fingerprint": p.fingerprint.clone().filter(|f| !f.is_empty()).unwrap_or_else(|| "chrome".into()),
        "serverName": p.sni.clone().unwrap_or_else(|| p.server.clone()),
        "publicKey": r.public_key,
        "shortId": r.short_id,
    })
}

/// Map a proxy to an Xray outbound, or None when unsupported.
pub fn outbound(p: &Proxy) -> Option<Value> {
    let mut out = json!({ "tag": "proxy", "protocol": p.kind });
    // Flat settings: the nested `vnext`/`servers` form was removed in Xray
    // 26.12.22, the flat one exists since 25.10.15 (MIN_VERSION).
    match p.kind.as_str() {
        "vless" => {
            let mut s = json!({
                "address": p.server, "port": p.port,
                "id": p.uuid.clone().unwrap_or_default(), "encryption": "none"
            });
            if let Some(flow) = &p.flow {
                s["flow"] = json!(flow);
            }
            out["settings"] = s;
        }
        "vmess" => {
            out["settings"] = json!({
                "address": p.server, "port": p.port,
                "id": p.uuid.clone().unwrap_or_default(),
                "alterId": p.alter_id.unwrap_or(0),
                // Xray reads `security`; `cipher` is mihomo's name and is ignored
                "security": p.cipher.clone().unwrap_or_else(|| "auto".into())
            });
        }
        "trojan" => {
            // no `flow`: TrojanClientConfig has no such field (Vision is
            // vless-only), Xray would drop it
            out["settings"] = json!({
                "address": p.server, "port": p.port,
                "password": p.password.clone().unwrap_or_default()
            });
        }
        "ss" => {
            out["protocol"] = json!("shadowsocks");
            out["settings"] = json!({
                "address": p.server, "port": p.port,
                "method": p.cipher.clone().unwrap_or_default(),
                "password": p.password.clone().unwrap_or_default()
            });
        }
        "hysteria2" => {
            out["protocol"] = json!("hysteria");
            out["settings"] = json!({"version": 2, "address": p.server, "port": p.port});
            out["streamSettings"] = json!({
                "network": "hysteria", "method": "hysteria", "security": "tls",
                "hysteriaSettings": {"version": 2, "auth": p.password.clone().unwrap_or_default()},
                "tlsSettings": tls_settings(p),
            });
            return Some(out);
        }
        // TUIC and AnyTLS have no Xray outbound (verified against Xray
        // 26.12.22: "unknown config id"): probing them only marked them dead
        _ => return None,
    }
    let net = p.network.clone().unwrap_or_else(|| "tcp".into());
    if matches!(net.as_str(), "http1" | "http" | "h2") {
        // mihomo's HTTP/1.1 masking and HTTP/2: Xray removed the HTTP
        // transport in 26.12.22 (migrated to XHTTP), http1 was never there
        return None;
    }
    if p.reality.is_some() && !matches!(net.as_str(), "tcp" | "raw" | "xhttp" | "grpc") {
        // Xray: "REALITY only supports RAW, XHTTP and gRPC"
        return None;
    }
    let mut ss = Map::new();
    ss.insert(
        "network".into(),
        // "tcp" is the old name of "raw" and is still accepted: it reaches
        // Xray 1.8.x too
        json!(match net.as_str() {
            "tcp" | "raw" => "tcp",
            other => other,
        }),
    );
    if p.reality.is_some() {
        ss.insert("security".into(), json!("reality"));
        ss.insert("realitySettings".into(), reality_settings(p));
    } else if p.tls {
        ss.insert("security".into(), json!("tls"));
        ss.insert("tlsSettings".into(), tls_settings(p));
    }
    match net.as_str() {
        "ws" | "httpupgrade" => {
            if let Some(ws) = &p.ws {
                // Xray has a `host` field and refuses a Host inside `headers`
                // (httpupgrade errors out, ws only warns about the deprecated form)
                let mut headers = ws.headers.clone();
                // every spelling: Xray compares header names case-insensitively
                let mut host = None;
                headers.retain(|k, v| {
                    if k.eq_ignore_ascii_case("host") {
                        if host.is_none() {
                            host = v.as_str().map(str::to_string);
                        }
                        false
                    } else {
                        true
                    }
                });
                let mut v = json!({"path": ws.path});
                if let Some(h) = host {
                    v["host"] = json!(h);
                }
                if !headers.is_empty() {
                    v["headers"] = Value::Object(headers);
                }
                ss.insert(format!("{}Settings", net), v);
            }
        }
        "grpc" => {
            let svc = p
                .grpc
                .as_ref()
                .map(|g| g.service_name.clone())
                .unwrap_or_default();
            ss.insert(
                "grpcSettings".into(),
                json!({"serviceName": svc, "multiMode": false}),
            );
        }
        "xhttp" => {
            if let Some(xh) = &p.xhttp {
                let mut v = json!({"path": xh.path, "mode": xh.mode});
                if let Some(h) = &xh.host {
                    // not in `headers`: Xray refuses "host" there and takes the
                    // request URL's host from this field
                    v["host"] = json!(h);
                }
                if let Some(extra) = &xh.extra {
                    v["extra"] = extra.clone();
                }
                ss.insert("xhttpSettings".into(), v);
            }
        }
        _ => {}
    }
    out["streamSettings"] = Value::Object(ss);
    Some(out)
}

/// Can Xray probe this node at all? A transport it cannot speak is skipped
/// by the sweep instead of being counted as a failure.
pub fn probe_supported(p: &Proxy) -> bool {
    outbound(p).is_some()
}

pub fn config(p: &Proxy, port: u16, auth: Option<(&str, &str)>) -> Option<Value> {
    let socks = match auth {
        Some((user, pass)) => json!({
            "auth": "password",
            "accounts": [{"user": user, "pass": pass}],
            "udp": false
        }),
        None => json!({"auth": "noauth", "udp": false}),
    };
    Some(json!({
        "log": {"logLevel": "warning"},
        "inbounds": [{
            "tag": "socks", "listen": "127.0.0.1", "port": port,
            "protocol": "socks", "settings": socks
        }],
        "outbounds": [outbound(p)?, {"tag": "direct", "protocol": "freedom"}],
    }))
}

/// SOCKS credentials of one probe: only its own Xray accepts them, so a port
/// taken by another worker's Xray cannot answer for this node (its password
/// differs). Unique per probe through the sweep sequence.
fn probe_auth(seq: usize) -> (String, String) {
    ("subd".to_string(), format!("{}-{seq}", std::process::id()))
}

/// One `curl` through the SOCKS port. Returns the http code or the body.
/// Keep a child out of our console/process group: Ctrl-C then stops the sweep
/// between probes instead of killing in-flight ones (a killed probe looks like
/// a failed node and would be written into the registry).
pub(crate) fn detached(cmd: &mut Command) {
    #[cfg(unix)]
    {
        use std::os::unix::process::CommandExt;
        cmd.process_group(0);
    }
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        const CREATE_NEW_PROCESS_GROUP: u32 = 0x0000_0200;
        cmd.creation_flags(CREATE_NEW_PROCESS_GROUP);
    }
}

fn curl(port: u16, url: &str, timeout: u64, body: bool, auth: &str) -> String {
    let mut cmd = Command::new("curl");
    cmd.args([
        "-s",
        "--max-time",
        &timeout.to_string(),
        "--socks5-hostname",
        &format!("127.0.0.1:{port}"),
        "-U",
        auth,
    ]);
    if body {
        cmd.arg(url);
    } else {
        cmd.args([
            "-o",
            if cfg!(windows) { "NUL" } else { "/dev/null" },
            "-w",
            "%{http_code}",
            url,
        ]);
    }
    detached(&mut cmd);
    cmd.output()
        .ok()
        .map(|o| String::from_utf8_lossy(&o.stdout).trim().to_string())
        .unwrap_or_default()
}

/// Run several curls concurrently, return their outputs in job order.
fn curl_many(
    port: u16,
    jobs: &[(&str, String, bool)],
    timeout: u64,
    auth: &str,
) -> Vec<(String, String)> {
    let mut children: Vec<(String, std::process::Child)> = Vec::new();
    for (key, url, body) in jobs {
        let mut cmd = Command::new("curl");
        cmd.args([
            "-s",
            "--max-time",
            &timeout.to_string(),
            "--socks5-hostname",
            &format!("127.0.0.1:{port}"),
            "-U",
            auth,
        ]);
        if *body {
            cmd.arg(url);
        } else {
            cmd.args([
                "-o",
                if cfg!(windows) { "NUL" } else { "/dev/null" },
                "-w",
                "%{http_code}",
                url,
            ]);
        }
        detached(&mut cmd);
        if let Ok(child) = cmd
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .spawn()
        {
            children.push((key.to_string(), child));
        }
    }
    children
        .into_iter()
        .map(|(key, child)| {
            let out = child.wait_with_output().ok();
            let text = out
                .map(|o| String::from_utf8_lossy(&o.stdout).trim().to_string())
                .unwrap_or_default();
            (key, text)
        })
        .collect()
}

fn service_ok(code: &str) -> bool {
    code.parse::<u16>()
        .map(|c| (200..400).contains(&c))
        .unwrap_or(false)
}

/// A file removed on drop: probe configs carry credentials and must not
/// outlive the probe, including on early returns and panics.
pub(crate) struct TempPath(pub(crate) std::path::PathBuf);

impl Drop for TempPath {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.0);
    }
}

/// A child process killed and reaped on drop.
struct ChildGuard(std::process::Child);

impl ChildGuard {
    fn kill(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

impl Drop for ChildGuard {
    fn drop(&mut self) {
        self.kill();
    }
}

/// Write a file that only the current user can read (mode 600 on unix).
pub(crate) fn write_private(path: &std::path::Path, data: &str) -> std::io::Result<()> {
    use std::io::Write;
    let mut opts = std::fs::OpenOptions::new();
    opts.write(true).create(true).truncate(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    let mut f = opts.open(path)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        // mode() applies only on creation; an existing file keeps its mode.
        let _ = f.set_permissions(std::fs::Permissions::from_mode(0o600));
    }
    f.write_all(data.as_bytes())
}

/// A free loopback port for one probe. The listener is closed right before
/// Xray binds it; asking the OS avoids the fixed `30000 + idx` range that
/// collided across concurrent sweeps.
fn free_port() -> Option<u16> {
    let l = std::net::TcpListener::bind("127.0.0.1:0").ok()?;
    let port = l.local_addr().ok()?.port();
    drop(l);
    Some(port)
}

/// Wait until `port` accepts a connection, `exited` becomes true, or the
/// timeout passes. Returns true when the port is ready.
pub(crate) fn wait_port(port: u16, timeout: Duration, exited: &mut dyn FnMut() -> bool) -> bool {
    let addr = std::net::SocketAddr::from(([127, 0, 0, 1], port));
    let deadline = Instant::now() + timeout;
    loop {
        if exited() {
            return false;
        }
        if std::net::TcpStream::connect_timeout(&addr, Duration::from_millis(100)).is_ok() {
            // the port may be another process's: Xray must still be alive
            return !exited();
        }
        if Instant::now() >= deadline {
            return false;
        }
        std::thread::sleep(Duration::from_millis(20));
    }
}

/// Remove probe configs left behind by a crashed sweep (older than `max_age`).
/// Only files matching our own `cfg_<digits...>.json` naming are touched.
pub(crate) fn cleanup_stale_probe_files(work_dir: &str, max_age: Duration) {
    let Ok(rd) = std::fs::read_dir(work_dir) else {
        return;
    };
    for e in rd.flatten() {
        let name = e.file_name().to_string_lossy().to_string();
        // strip, not index: `cfg_.json` would slice 4..3 and panic
        let ours = name
            .strip_prefix("cfg_")
            .and_then(|s| s.strip_suffix(".json"))
            .map(|mid| {
                !mid.is_empty()
                    && mid
                        .split('_')
                        .all(|part| !part.is_empty() && part.bytes().all(|b| b.is_ascii_digit()))
            })
            .unwrap_or(false);
        if !ours {
            continue;
        }
        let stale = e
            .metadata()
            .and_then(|m| m.modified())
            .map(|t| t.elapsed().map(|age| age >= max_age).unwrap_or(false))
            .unwrap_or(false);
        if stale {
            let _ = std::fs::remove_file(e.path());
        }
    }
}

/// Tell the operator once per process that the baseline URL is not a
/// generate_204 endpoint: every node is then marked dead (and the registry
/// fills with failures) with no other hint.
pub(crate) fn warn_bad_baseline(code: &str) -> bool {
    // "000"/"" is a failed request through the node: that may be the node, not
    // the URL, so it is not reported here
    if code == "000" || code.is_empty() {
        return false;
    }
    if BASELINE_WARNED.swap(true, std::sync::atomic::Ordering::Relaxed) {
        return false;
    }
    crate::logging::warn(&format!(
        "check_url returned {code}, expected 204 - every node will be marked dead \
         (is test.check_url a generate_204 endpoint?)"
    ));
    true
}

/// Forget the last warning: called at the start of every sweep, so a URL that
/// breaks again after being fixed is reported again (at most once per sweep).
pub(crate) fn reset_baseline_warning() {
    BASELINE_WARNED.store(false, std::sync::atomic::Ordering::Relaxed);
}

static BASELINE_WARNED: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);

/// One probe attempt. `None` means the Xray process died before the baseline
/// (its port was taken by another process): retry with a fresh port instead of
/// attributing another node's answer to this one.
fn probe_once(
    idx: usize,
    p: &Proxy,
    services: &[(String, String)],
    check_url: &str,
    main_echo: &str,
    cfg: &TestCfg,
) -> Option<NodeResult> {
    let port = free_port()?;
    static PROBE_SEQ: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);
    let seq = PROBE_SEQ.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    let (user, pass) = probe_auth(seq);
    let conf = config(p, port, Some((&user, &pass)))?;
    let auth = format!("{user}:{pass}");
    let path = TempPath(std::path::PathBuf::from(format!(
        "{}/cfg_{}_{}_{}.json",
        cfg.work_dir.trim_end_matches('/'),
        std::process::id(),
        idx,
        seq
    )));
    write_private(&path.0, &conf.to_string()).ok()?;
    let mut cmd = Command::new(&cfg.xray_bin);
    cmd.args(["run", "-c"])
        .arg(&path.0)
        // never read our terminal: a background process group would stop on
        // SIGTTIN and wait forever
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null());
    detached(&mut cmd);
    let mut child = ChildGuard(cmd.spawn().ok()?);
    // Wait until Xray listens on its SOCKS port, but notice an early exit (the
    // port was taken): a fixed sleep would mark a slow start as a dead node.
    if !wait_port(port, Duration::from_secs(3), &mut || {
        child.0.try_wait().ok().flatten().is_some()
    }) {
        // a real exit means the port was taken: retry with another one. A
        // timeout means Xray is stuck, and a second identical attempt cannot
        // help - report the node as dead now instead of after another 3 s.
        if child.0.try_wait().ok().flatten().is_some() {
            return None;
        }
        return Some(NodeResult {
            services: vec![],
            main_exit: String::new(),
            latency_ms: 0,
            dead: true,
        });
    }
    let started = Instant::now();
    let base = curl(port, check_url, cfg.timeout_sec, false, &auth);
    let latency = started.elapsed().as_millis() as u64;
    // Xray that failed to bind exits right after its port appeared (another
    // process owned it): neither its answer nor its failure belongs to this
    // node - retry with a fresh port instead
    if child.0.try_wait().ok().flatten().is_some() {
        return None;
    }
    if base != "204" {
        warn_bad_baseline(&base);
        return Some(NodeResult {
            services: vec![],
            main_exit: String::new(),
            latency_ms: latency,
            dead: true,
        });
    }
    let mut jobs: Vec<(&str, String, bool)> = Vec::new();
    let half = services.len() / 2;
    for (name, url) in &services[..half] {
        jobs.push((name.as_str(), url.clone(), false));
    }
    let mut results = curl_many(port, &jobs, cfg.timeout_sec, &auth);
    let mut jobs2: Vec<(&str, String, bool)> = Vec::new();
    for (name, url) in &services[half..] {
        jobs2.push((name.as_str(), url.clone(), false));
    }
    jobs2.push(("__main", main_echo.to_string(), true));
    results.extend(curl_many(port, &jobs2, cfg.timeout_sec, &auth));
    let exited = child.0.try_wait().ok().flatten().is_some();
    drop(child);
    if exited {
        // it died mid-probe: the missing answers are not the node's fault
        return None;
    }

    let mut working = Vec::new();
    let mut main_exit = String::new();
    for (key, val) in results {
        if key == "__main" {
            main_exit = serde_json::from_str::<Value>(&val)
                .ok()
                .and_then(|v| v.get("ip").and_then(Value::as_str).map(str::to_string))
                .unwrap_or_default();
            if main_exit.is_empty() {
                // fallback: plain-text echo (IPv4 or IPv6)
                if val.parse::<std::net::IpAddr>().is_ok() {
                    main_exit = val;
                }
            }
        } else if service_ok(&val) {
            working.push(key);
        }
    }
    Some(NodeResult {
        services: working,
        main_exit,
        latency_ms: latency,
        dead: false,
    })
}

/// Probe one node: baseline, then services and exit IP through the same Xray.
pub fn test_node(
    idx: usize,
    p: &Proxy,
    services: &[(String, String)],
    check_url: &str,
    main_echo: &str,
    cfg: &TestCfg,
) -> NodeResult {
    for _ in 0..2 {
        if let Some(r) = probe_once(idx, p, services, check_url, main_echo, cfg) {
            return r;
        }
    }
    NodeResult {
        services: vec![],
        main_exit: String::new(),
        latency_ms: 0,
        dead: true,
    }
}

/// Is the binary runnable? (an existing file at an absolute path, or on PATH)
pub fn binary_available(bin: &str) -> bool {
    if std::path::Path::new(bin).is_absolute() {
        return std::path::Path::new(bin).is_file();
    }
    std::env::var_os("PATH")
        .map(|paths| {
            std::env::split_paths(&paths)
                .any(|d| d.join(bin).is_file() || d.join(format!("{bin}.exe")).is_file())
        })
        .unwrap_or(false)
}

/// Fast TCP reachability pre-check (UDP protocols always pass).
pub fn tcp_open(p: &Proxy, timeout: Duration) -> bool {
    if p.is_udp() {
        return true;
    }
    any_open(&resolve_ips(&p.server), p.port, timeout)
}

/// Try every address: the first may be an unreachable family (IPv6 first on
/// an IPv4-only box) and the node would be skipped without trying the rest.
pub(crate) fn any_open(addrs: &[String], port: u16, timeout: Duration) -> bool {
    addrs.iter().any(|ip| {
        let Ok(ip) = ip.parse::<std::net::IpAddr>() else {
            return false;
        };
        let addr = std::net::SocketAddr::new(ip, port);
        TcpStream::connect_timeout(&addr, timeout).is_ok()
    })
}

/// How long a failed lookup is remembered: a transient DNS timeout must not
/// mark a host unreachable for the whole process lifetime, but retrying a
/// dead domain on every call is worse.
const NEGATIVE_TTL: Duration = Duration::from_secs(600);
/// A lookup that timed out is retried sooner than one that answered nothing.
const RETRY_TTL: Duration = Duration::from_secs(30);
/// Entries kept in the cache: a long-running process sees many hosts, so past
/// this the entries that expire first are evicted (a positive one is just
/// resolved again).
const RESOLVE_CACHE_MAX: usize = 4096;

/// Lookup results: a found address is kept for the process lifetime, a
/// failure until its TTL, and the hosts a thread is already resolving.
#[derive(Default)]
struct ResolveState {
    /// host -> (addresses, expiry): `None` never expires, `Some` is a failure.
    cache: std::collections::HashMap<String, (Vec<String>, Option<Instant>)>,
    /// Hosts a resolver thread is working on. Only that thread clears the
    /// mark (when it really ends), so a stuck lookup is not duplicated.
    in_flight: std::collections::HashSet<String>,
    /// Hosts whose thread outlived the wait: waiting for it again would only
    /// block the caller. Cleared by the thread when it finally ends.
    stuck: std::collections::HashSet<String>,
}

fn resolve_state() -> &'static (std::sync::Mutex<ResolveState>, std::sync::Condvar) {
    static STATE: std::sync::OnceLock<(std::sync::Mutex<ResolveState>, std::sync::Condvar)> =
        std::sync::OnceLock::new();
    STATE.get_or_init(Default::default)
}

/// Resolve a host to an IP with a bounded wait: the system resolver has no
/// timeout and can block for minutes on dead domains. A host is resolved by
/// one thread at a time (the others wait for its result), a failure is cached
/// for `NEGATIVE_TTL` and a found address for the process lifetime.
pub fn resolve_ip(host: &str) -> String {
    resolve_ips(host).into_iter().next().unwrap_or_default()
}

/// Every address of a host (bounded), cached like [`resolve_ip`]: a
/// dual-stack host often lists an address this machine cannot reach first.
pub fn resolve_ips(host: &str) -> Vec<String> {
    resolve_with(host, |h| {
        use std::net::ToSocketAddrs;
        let Ok(addrs) = (h, 443u16).to_socket_addrs() else {
            return Vec::new();
        };
        let mut seen = std::collections::HashSet::new();
        addrs
            .take(4)
            .map(|a| a.ip().to_string())
            .filter(|ip| seen.insert(ip.clone()))
            .collect()
    })
}

pub(crate) fn resolve_with(
    host: &str,
    lookup: impl FnOnce(&str) -> Vec<String> + Send + 'static,
) -> Vec<String> {
    resolve_with_ttl(host, lookup, Duration::from_secs(3), RETRY_TTL)
}

/// [`resolve_with`] with the wait and retry TTL as parameters: a test cannot
/// spend the real 3 s + 30 s to reach the stuck path.
pub(crate) fn resolve_with_ttl(
    host: &str,
    lookup: impl FnOnce(&str) -> Vec<String> + Send + 'static,
    wait: Duration,
    retry: Duration,
) -> Vec<String> {
    if let Ok(ip) = host.parse::<std::net::IpAddr>() {
        return vec![ip.to_string()];
    }
    let (state, cv) = resolve_state();
    let mut st = state.lock().unwrap_or_else(|e| e.into_inner());
    loop {
        match st.cache.get(host).cloned() {
            Some((ip, until)) if until.is_none_or(|t| Instant::now() < t) => return ip,
            // an expired failure: look it up again
            Some(_) => {
                st.cache.remove(host);
            }
            None => {}
        }
        if st.in_flight.contains(host) {
            if st.stuck.contains(host) {
                // the resolver for this host already outlived its wait: do not
                // block again (and never spawn a second thread for it)
                return Vec::new();
            }
            // one thread resolves; the others wait for its result instead of
            // spawning another resolver thread
            st = cv
                .wait_timeout(st, wait + Duration::from_secs(1))
                .unwrap_or_else(|e| e.into_inner())
                .0;
            continue;
        }
        st.in_flight.insert(host.to_string());
        break;
    }
    drop(st);
    let host_owned = host.to_string();
    let (tx, rx) = std::sync::mpsc::channel();
    // Builder, not spawn(): a panic here would leave the host in flight forever
    let spawned = std::thread::Builder::new().spawn(move || {
        let ip = lookup(&host_owned);
        let delivered = tx.send(ip).is_ok();
        // A delivered result is recorded - and the mark cleared - by the
        // waiter. Not when it already timed out: it marked the host stuck,
        // and a late send can still succeed while its receiver exists, so
        // the mark is cleared here under the same lock in that case.
        let (state, cv) = resolve_state();
        let mut st = state.lock().unwrap_or_else(|e| e.into_inner());
        if !delivered || st.stuck.contains(&host_owned) {
            st.in_flight.remove(&host_owned);
            st.stuck.remove(&host_owned);
            cv.notify_all();
        }
    });
    if spawned.is_err() {
        let mut st = state.lock().unwrap_or_else(|e| e.into_inner());
        st.in_flight.remove(host);
        cv.notify_all();
        return Vec::new();
    }
    let (ip, timed_out) = match rx.recv_timeout(wait) {
        Ok(ip) => (ip, false),
        Err(_) => (Vec::new(), true),
    };
    let mut st = state.lock().unwrap_or_else(|e| e.into_inner());
    let mut ip = ip;
    let mut timed_out = timed_out;
    if timed_out {
        // the send may have won the race with the timeout: take the result
        match rx.try_recv() {
            Ok(late) => {
                ip = late;
                timed_out = false;
            }
            // the resolver thread died without a result (a panic in the
            // lookup): nothing will ever clear its mark but us
            Err(std::sync::mpsc::TryRecvError::Disconnected) => {
                st.in_flight.remove(host);
                timed_out = false;
            }
            Err(std::sync::mpsc::TryRecvError::Empty) => {}
        }
    }
    if timed_out {
        // the thread may still be running: keep its mark and remember that a
        // wait would be pointless (it clears both when it sends or dies)
        st.stuck.insert(host.to_string());
    } else {
        // the result is recorded below: the next caller finds the cache
        st.in_flight.remove(host);
        st.stuck.remove(host);
    }
    let until = if ip.is_empty() {
        // a timeout may be a slow-but-working resolver: retry sooner
        Some(Instant::now() + if timed_out { retry } else { NEGATIVE_TTL })
    } else {
        None
    };
    if st.cache.len() >= RESOLVE_CACHE_MAX {
        let now = Instant::now();
        st.cache
            .retain(|_, (_, until)| until.is_none_or(|t| now < t));
        if st.cache.len() >= RESOLVE_CACHE_MAX {
            // still full: evict what expires first (failures before the
            // non-expiring found addresses)
            let mut keys: Vec<(bool, Option<Instant>, String)> = st
                .cache
                .iter()
                .map(|(k, (_, until))| (until.is_none(), *until, k.clone()))
                .collect();
            keys.sort();
            for (_, _, k) in keys
                .into_iter()
                .take(st.cache.len() - RESOLVE_CACHE_MAX + 1)
            {
                st.cache.remove(&k);
            }
        }
    }
    st.cache.insert(host.to_string(), (ip.clone(), until));
    cv.notify_all();
    ip
}

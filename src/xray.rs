//! Xray outbound generation and node probing.
//!
//! A node is tested by starting a short-lived Xray process with a SOCKS inbound
//! and one outbound, then issuing curl requests through it.

use crate::model::Proxy;
use serde_json::{Map, Value, json};
use std::net::TcpStream;
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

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
    json!({
        "serverName": p.sni.clone().or(Some(p.server.clone())).unwrap_or_default(),
        "allowInsecure": p.skip_cert_verify,
        "fingerprint": p.fingerprint.clone().unwrap_or_else(|| "chrome".into()),
        "alpn": p.alpn,
    })
}

fn reality_settings(p: &Proxy) -> Value {
    let r = p.reality.clone().unwrap_or_default();
    json!({
        "show": false,
        "fingerprint": p.fingerprint.clone().unwrap_or_else(|| "chrome".into()),
        "serverName": p.sni.clone().unwrap_or_else(|| p.server.clone()),
        "publicKey": r.public_key,
        "shortId": r.short_id,
    })
}

/// Map a proxy to an Xray outbound, or None when unsupported.
pub fn outbound(p: &Proxy) -> Option<Value> {
    let mut out = json!({ "tag": "proxy", "protocol": p.kind });
    match p.kind.as_str() {
        "vless" => {
            let mut user = json!({"id": p.uuid.clone().unwrap_or_default(), "encryption": "none"});
            if let Some(flow) = &p.flow {
                user["flow"] = json!(flow);
            }
            out["settings"] = json!({"vnext": [{
                "address": p.server, "port": p.port,
                "users": [user]
            }]});
        }
        "vmess" => {
            out["settings"] = json!({"vnext": [{
                "address": p.server, "port": p.port,
                "users": [{
                    "id": p.uuid.clone().unwrap_or_default(),
                    "alterId": p.alter_id.unwrap_or(0),
                    "cipher": p.cipher.clone().unwrap_or_else(|| "auto".into())
                }]
            }]});
        }
        "trojan" => {
            let mut srv = json!({
                "address": p.server, "port": p.port,
                "password": p.password.clone().unwrap_or_default()
            });
            if let Some(flow) = &p.flow {
                srv["flow"] = json!(flow);
            }
            out["settings"] = json!({"servers": [srv]});
        }
        "ss" => {
            out["protocol"] = json!("shadowsocks");
            out["settings"] = json!({"servers": [{
                "address": p.server, "port": p.port,
                "method": p.cipher.clone().unwrap_or_default(),
                "password": p.password.clone().unwrap_or_default()
            }]});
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
        "tuic" => {
            out["settings"] = json!({
                "address": p.server, "port": p.port,
                "uuid": p.uuid.clone().unwrap_or_default(),
                "password": p.password.clone().unwrap_or_default(),
            });
            out["streamSettings"] = json!({"security": "tls", "tlsSettings": tls_settings(p)});
        }
        "anytls" => {
            out["settings"] = json!({
                "address": p.server, "port": p.port,
                "password": p.password.clone().unwrap_or_default(),
            });
            out["streamSettings"] = json!({"security": "tls", "tlsSettings": tls_settings(p)});
        }
        _ => return None,
    }
    let net = p.network.clone().unwrap_or_else(|| "tcp".into());
    let mut ss = Map::new();
    ss.insert(
        "network".into(),
        json!(match net.as_str() {
            "tcp" | "raw" => "raw",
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
                ss.insert(
                    format!("{}Settings", net),
                    json!({"path": ws.path, "headers": ws.headers}),
                );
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
                    v["headers"] = json!({"Host": h});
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

pub fn config(p: &Proxy, port: u16) -> Option<Value> {
    Some(json!({
        "log": {"logLevel": "warning"},
        "inbounds": [{
            "tag": "socks", "listen": "127.0.0.1", "port": port,
            "protocol": "socks", "settings": {"auth": "noauth", "udp": false}
        }],
        "outbounds": [outbound(p)?, {"tag": "direct", "protocol": "freedom"}],
    }))
}

/// One `curl` through the SOCKS port. Returns the http code or the body.
fn curl(port: u16, url: &str, timeout: u64, body: bool) -> String {
    let mut cmd = Command::new("curl");
    cmd.args([
        "-s",
        "--max-time",
        &timeout.to_string(),
        "--socks5-hostname",
        &format!("127.0.0.1:{port}"),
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
    cmd.output()
        .ok()
        .map(|o| String::from_utf8_lossy(&o.stdout).trim().to_string())
        .unwrap_or_default()
}

/// Run several curls concurrently, return their outputs in job order.
fn curl_many(port: u16, jobs: &[(&str, String, bool)], timeout: u64) -> Vec<(String, String)> {
    let mut children: Vec<(String, std::process::Child)> = Vec::new();
    for (key, url, body) in jobs {
        let mut cmd = Command::new("curl");
        cmd.args([
            "-s",
            "--max-time",
            &timeout.to_string(),
            "--socks5-hostname",
            &format!("127.0.0.1:{port}"),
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
        if let Ok(child) = cmd.stdout(Stdio::piped()).stderr(Stdio::null()).spawn() {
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

/// Probe one node: baseline, then services and exit IP through the same Xray.
pub fn test_node(
    idx: usize,
    p: &Proxy,
    services: &[(String, String)],
    check_url: &str,
    main_echo: &str,
    cfg: &TestCfg,
) -> NodeResult {
    let port = 30000 + (idx % 20000) as u16;
    let dead = || NodeResult {
        services: vec![],
        main_exit: String::new(),
        latency_ms: 0,
        dead: true,
    };
    let Some(conf) = config(p, port) else {
        return dead();
    };
    let path = format!("{}/cfg_{}.json", cfg.work_dir.trim_end_matches('/'), idx);
    if std::fs::write(&path, conf.to_string()).is_err() {
        return dead();
    }
    let mut child = match Command::new(&cfg.xray_bin)
        .args(["run", "-c", &path])
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
    {
        Ok(c) => c,
        Err(_) => {
            let _ = std::fs::remove_file(&path);
            return dead();
        }
    };
    std::thread::sleep(Duration::from_millis(350));
    let started = Instant::now();
    let base = curl(port, check_url, cfg.timeout_sec, false);
    let latency = started.elapsed().as_millis() as u64;
    if base != "204" {
        let _ = child.kill();
        let _ = child.wait();
        let _ = std::fs::remove_file(&path);
        return NodeResult {
            services: vec![],
            main_exit: String::new(),
            latency_ms: latency,
            dead: true,
        };
    }
    let mut jobs: Vec<(&str, String, bool)> = Vec::new();
    let half = services.len() / 2;
    for (name, url) in &services[..half] {
        jobs.push((name.as_str(), url.clone(), false));
    }
    let mut results = curl_many(port, &jobs, cfg.timeout_sec);
    let mut jobs2: Vec<(&str, String, bool)> = Vec::new();
    for (name, url) in &services[half..] {
        jobs2.push((name.as_str(), url.clone(), false));
    }
    jobs2.push(("__main", main_echo.to_string(), true));
    results.extend(curl_many(port, &jobs2, cfg.timeout_sec));
    let _ = child.kill();
    let _ = child.wait();
    let _ = std::fs::remove_file(&path);

    let mut working = Vec::new();
    let mut main_exit = String::new();
    for (key, val) in results {
        if key == "__main" {
            main_exit = serde_json::from_str::<Value>(&val)
                .ok()
                .and_then(|v| v.get("ip").and_then(Value::as_str).map(str::to_string))
                .unwrap_or_default();
            if main_exit.is_empty() {
                // fallback: plain-text echo
                if val.split('.').count() == 4 && val.parse::<std::net::Ipv4Addr>().is_ok() {
                    main_exit = val;
                }
            }
        } else if service_ok(&val) {
            working.push(key);
        }
    }
    NodeResult {
        services: working,
        main_exit,
        latency_ms: latency,
        dead: false,
    }
}

/// Fast TCP reachability pre-check (UDP protocols always pass).
pub fn tcp_open(p: &Proxy, timeout: Duration) -> bool {
    if p.is_udp() {
        return true;
    }
    let addr = resolve_ip(&p.server);
    if addr.is_empty() {
        return false;
    }
    use std::net::ToSocketAddrs;
    match (addr.as_str(), p.port).to_socket_addrs() {
        Ok(addrs) => addrs
            .take(3)
            .any(|a| TcpStream::connect_timeout(&a, timeout).is_ok()),
        Err(_) => false,
    }
}

/// Resolve a host to an IP with a bounded wait: the system resolver has no
/// timeout and can block for minutes on dead domains. Results are cached for
/// the lifetime of the process (a sweep resolves the same hosts many times).
pub fn resolve_ip(host: &str) -> String {
    use std::net::IpAddr;
    use std::sync::{Mutex, OnceLock};
    static CACHE: OnceLock<Mutex<std::collections::HashMap<String, String>>> = OnceLock::new();
    if let Ok(ip) = host.parse::<IpAddr>() {
        return ip.to_string();
    }
    let cache = CACHE.get_or_init(|| Mutex::new(std::collections::HashMap::new()));
    if let Some(ip) = cache.lock().unwrap().get(host) {
        return ip.clone();
    }
    let host_owned = host.to_string();
    let (tx, rx) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        use std::net::ToSocketAddrs;
        let ip = (host_owned.as_str(), 443u16)
            .to_socket_addrs()
            .ok()
            .and_then(|mut a| a.next())
            .map(|a| a.ip().to_string())
            .unwrap_or_default();
        let _ = tx.send(ip);
    });
    let ip = rx.recv_timeout(Duration::from_secs(3)).unwrap_or_default();
    cache.lock().unwrap().insert(host.to_string(), ip.clone());
    ip
}

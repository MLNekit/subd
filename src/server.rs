//! Minimal HTTP server: serves the published artifact by name in several
//! client formats.
//!
//! Routes:
//!   GET /health                     -> "ok"
//!   GET /share/<name>               -> artifact in the format matching the UA
//!   GET /share/col/<name>           -> same
//!   GET /share/sub/<name>           -> same
//!
//! Format: `?target=json|b64|clash|singbox` wins; otherwise sniffed from the
//! User-Agent (clash/mihomo -> clash, sing-box -> singbox, Exclave -> json,
//! everything else -> b64 links).
//!
//! If `token_file` is configured, `?token=...` must match its content.

use crate::format;
use crate::model::Proxy;
use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::sync::Arc;

#[derive(Clone)]
pub struct ServerCfg {
    pub listen: String,
    pub data_dir: String,
    pub token: Option<String>,
    pub formats: std::collections::BTreeMap<String, Vec<String>>,
}

pub fn serve(cfg: ServerCfg) {
    let listener = TcpListener::bind(&cfg.listen)
        .unwrap_or_else(|e| panic!("cannot listen on {}: {e}", cfg.listen));
    crate::logging::info(&format!("listening on {}", cfg.listen));
    let cfg = Arc::new(cfg);
    for stream in listener.incoming().flatten() {
        let cfg = Arc::clone(&cfg);
        std::thread::spawn(move || handle(stream, &cfg));
    }
}

fn respond(stream: &mut TcpStream, status: &str, ctype: &str, body: &str) {
    let head = format!(
        "HTTP/1.1 {status}\r\nContent-Type: {ctype}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        body.len()
    );
    let _ = stream.write_all(head.as_bytes());
    let _ = stream.write_all(body.as_bytes());
}

fn pick_format(
    ua: &str,
    query: &str,
    formats: &std::collections::BTreeMap<String, Vec<String>>,
) -> String {
    if let Some(t) = query.split('&').find_map(|kv| kv.strip_prefix("target=")) {
        let t = match t.to_ascii_lowercase().as_str() {
            "yaml" | "meta" | "mihomo" | "clash-meta" | "clashmeta" => "clash".to_string(),
            "sing-box" | "sing_box" => "singbox".to_string(),
            "v2ray" | "v2rayn" | "shadowrocket" => "b64".to_string(),
            other => other.to_string(),
        };
        return if formats.contains_key(&t) {
            t
        } else {
            "b64".into()
        };
    }
    let ua = ua.to_ascii_lowercase();
    for (fmt, keys) in formats {
        if keys.iter().any(|k| ua.contains(&k.to_ascii_lowercase())) {
            return fmt.clone();
        }
    }
    "b64".into()
}

fn handle(mut stream: TcpStream, cfg: &ServerCfg) {
    let mut buf = [0u8; 16384];
    let n = stream.read(&mut buf).unwrap_or(0);
    let req = String::from_utf8_lossy(&buf[..n]);
    let line = req.lines().next().unwrap_or("");
    let mut parts = line.split_whitespace();
    let method = parts.next().unwrap_or("");
    let target = parts.next().unwrap_or("/");
    if method != "GET" && method != "HEAD" {
        return respond(
            &mut stream,
            "405 Method Not Allowed",
            "text/plain",
            "method",
        );
    }
    let (path, query) = match target.split_once('?') {
        Some((p, q)) => (p, q),
        None => (target, ""),
    };
    if path == "/health" {
        return respond(&mut stream, "200 OK", "text/plain", "ok");
    }
    if path == "/metrics" {
        let body = crate::metrics::render(std::path::Path::new(&cfg.data_dir));
        return respond(&mut stream, "200 OK", "text/plain; version=0.0.4", &body);
    }
    let rest = path
        .strip_prefix("/share/col/")
        .or_else(|| path.strip_prefix("/share/sub/"))
        .or_else(|| path.strip_prefix("/share/"));
    let name = match rest {
        Some(n) if !n.is_empty() && !n.contains('/') && !n.contains("..") => n,
        _ => return respond(&mut stream, "404 Not Found", "text/plain", "not found"),
    };
    if let Some(expected) = &cfg.token {
        let token = query
            .split('&')
            .find_map(|kv| kv.strip_prefix("token="))
            .unwrap_or("");
        if token != expected {
            return respond(&mut stream, "404 Not Found", "text/plain", "not found");
        }
    }
    let file = format!("{}/{}.json", cfg.data_dir.trim_end_matches('/'), name);
    let Ok(raw) = std::fs::read_to_string(&file) else {
        return respond(&mut stream, "404 Not Found", "text/plain", "not found");
    };
    let ua = req
        .lines()
        .find(|l| l.to_ascii_lowercase().starts_with("user-agent:"))
        .and_then(|l| l.split_once(':').map(|(_, v)| v.trim().to_string()))
        .unwrap_or_default();
    let fmt = pick_format(&ua, query, &cfg.formats);
    if fmt == "json" {
        return respond(&mut stream, "200 OK", "application/json", &raw);
    }
    let proxies: Vec<Proxy> = match serde_json::from_str(&raw) {
        Ok(v) => v,
        Err(_) => {
            return respond(
                &mut stream,
                "500 Internal Server Error",
                "text/plain",
                "artifact",
            );
        }
    };
    match fmt.as_str() {
        "clash" => respond(
            &mut stream,
            "200 OK",
            "text/yaml; charset=utf-8",
            &format::to_clash(&proxies),
        ),
        "singbox" => respond(
            &mut stream,
            "200 OK",
            "application/json",
            &format::to_singbox(&proxies),
        ),
        _ => respond(
            &mut stream,
            "200 OK",
            "text/plain; charset=utf-8",
            &format::to_b64(&proxies),
        ),
    }
}

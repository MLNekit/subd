//! Output formats for the published artifact, so any client can consume it:
//!   json     - array of proxy objects (Sub-Store schema)
//!   b64      - base64 of a newline-joined share-link list (v2ray-style)
//!   clash    - mihomo/Clash YAML profile
//!   singbox  - sing-box JSON profile

use crate::model::Proxy;
use crate::parse::b64_encode;
use serde_json::{Map, Value, json};

// ---------------------------------------------------------------------------
// share links

fn enc(s: &str) -> String {
    let mut out = String::new();
    for b in s.bytes() {
        match b {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~' => {
                out.push(b as char)
            }
            _ => out.push_str(&format!("%{:02X}", b)),
        }
    }
    out
}

fn query(pairs: &[(&str, String)]) -> String {
    pairs
        .iter()
        .filter(|(_, v)| !v.is_empty())
        .map(|(k, v)| format!("{}={}", k, enc(v)))
        .collect::<Vec<_>>()
        .join("&")
}

fn net_of(p: &Proxy) -> String {
    match p.network.as_deref() {
        Some("raw") | None => "tcp".into(),
        Some(n) => n.into(),
    }
}

pub fn link(p: &Proxy) -> Option<String> {
    let name = enc(p.name.as_deref().unwrap_or(""));
    let net = net_of(p);
    let mut q: Vec<(&str, String)> = vec![("type", net.clone())];
    if p.tls {
        if let Some(r) = &p.reality {
            q.push(("security", "reality".into()));
            q.push(("pbk", r.public_key.clone()));
            q.push(("sid", r.short_id.clone()));
        } else {
            q.push(("security", "tls".into()));
        }
        if let Some(s) = &p.sni {
            q.push(("sni", s.clone()));
        }
        if let Some(fp) = &p.fingerprint {
            q.push(("fp", fp.clone()));
        }
        if !p.alpn.is_empty() {
            q.push(("alpn", p.alpn.join(",")));
        }
    }
    match net.as_str() {
        "ws" | "httpupgrade" => {
            if let Some(ws) = &p.ws {
                q.push(("path", ws.path.clone()));
                if let Some(Value::String(h)) = ws.headers.get("Host") {
                    q.push(("host", h.clone()));
                }
            }
        }
        "grpc" => {
            if let Some(g) = &p.grpc {
                q.push(("serviceName", g.service_name.clone()));
            }
        }
        "xhttp" => {
            if let Some(x) = &p.xhttp {
                q.push(("path", x.path.clone()));
                q.push(("mode", x.mode.clone()));
                if let Some(h) = &x.host {
                    q.push(("host", h.clone()));
                }
                if let Some(extra) = &x.extra {
                    q.push(("extra", extra.to_string()));
                }
            }
        }
        _ => {}
    }
    match p.kind.as_str() {
        "vless" => {
            q.push(("encryption", "none".into()));
            Some(format!(
                "vless://{}@{}:{}?{}#{}",
                p.uuid.clone().unwrap_or_default(),
                p.server,
                p.port,
                query(&q),
                name
            ))
        }
        "vmess" => {
            let mut m = Map::new();
            m.insert("v".into(), json!("2"));
            m.insert("ps".into(), json!(p.name.clone().unwrap_or_default()));
            m.insert("add".into(), json!(p.server));
            m.insert("port".into(), json!(p.port.to_string()));
            m.insert("id".into(), json!(p.uuid.clone().unwrap_or_default()));
            m.insert("aid".into(), json!(p.alter_id.unwrap_or(0).to_string()));
            m.insert(
                "scy".into(),
                json!(p.cipher.clone().unwrap_or_else(|| "auto".into())),
            );
            m.insert("net".into(), json!(net));
            m.insert("type".into(), json!("none"));
            if p.tls {
                m.insert("tls".into(), json!("tls"));
                m.insert("sni".into(), json!(p.sni.clone().unwrap_or_default()));
                m.insert("alpn".into(), json!(p.alpn.join(",")));
                m.insert(
                    "fp".into(),
                    json!(p.fingerprint.clone().unwrap_or_default()),
                );
            }
            if let Some(ws) = &p.ws {
                m.insert("path".into(), json!(ws.path));
                if let Some(Value::String(h)) = ws.headers.get("Host") {
                    m.insert("host".into(), json!(h));
                }
            }
            Some("vmess://".to_string() + &b64_encode(&Value::Object(m).to_string()))
        }
        "trojan" => Some(format!(
            "trojan://{}@{}:{}?{}#{}",
            enc(p.password.as_deref().unwrap_or("")),
            p.server,
            p.port,
            query(&q),
            name
        )),
        "ss" => {
            let creds = b64_encode(&format!(
                "{}:{}",
                p.cipher.clone().unwrap_or_default(),
                p.password.clone().unwrap_or_default()
            ));
            Some(format!("ss://{}@{}:{}#{}", creds, p.server, p.port, name))
        }
        "hysteria2" => {
            let mut hq: Vec<(&str, String)> = vec![];
            if let Some(s) = &p.sni {
                hq.push(("sni", s.clone()));
            }
            hq.push((
                "insecure",
                if p.skip_cert_verify {
                    "1".into()
                } else {
                    "0".into()
                },
            ));
            Some(format!(
                "hysteria2://{}@{}:{}?{}#{}",
                enc(p.password.as_deref().unwrap_or("")),
                p.server,
                p.port,
                query(&hq),
                name
            ))
        }
        "tuic" => {
            let mut tq: Vec<(&str, String)> = vec![];
            if let Some(s) = &p.sni {
                tq.push(("sni", s.clone()));
            }
            Some(format!(
                "tuic://{}:{}@{}:{}?{}#{}",
                p.uuid.clone().unwrap_or_default(),
                enc(p.password.as_deref().unwrap_or("")),
                p.server,
                p.port,
                query(&tq),
                name
            ))
        }
        "anytls" => {
            let mut aq: Vec<(&str, String)> = vec![];
            if let Some(s) = &p.sni {
                aq.push(("sni", s.clone()));
            }
            Some(format!(
                "anytls://{}@{}:{}?{}#{}",
                enc(p.password.as_deref().unwrap_or("")),
                p.server,
                p.port,
                query(&aq),
                name
            ))
        }
        _ => None,
    }
}

pub fn to_links(proxies: &[Proxy]) -> String {
    proxies
        .iter()
        .filter_map(link)
        .collect::<Vec<_>>()
        .join("\n")
}

pub fn to_b64(proxies: &[Proxy]) -> String {
    b64_encode(&to_links(proxies))
}

// ---------------------------------------------------------------------------
// clash / mihomo yaml

fn yaml_scalar(s: &str) -> String {
    if s.is_empty() {
        return "\"\"".into();
    }
    let plain = s
        .chars()
        .all(|c| c.is_alphanumeric() || "-_./:@".contains(c));
    if plain {
        s.to_string()
    } else {
        format!("\"{}\"", s.replace('\\', "\\\\").replace('"', "\\\""))
    }
}

fn emit(v: &Value, indent: usize, out: &mut String) {
    let pad = " ".repeat(indent);
    match v {
        Value::Object(m) => {
            for (k, val) in m {
                match val {
                    Value::Object(inner) if inner.is_empty() => {
                        out.push_str(&format!("{}{}: {{}}\n", pad, k))
                    }
                    Value::Array(inner) if inner.is_empty() => {
                        out.push_str(&format!("{}{}: []\n", pad, k))
                    }
                    Value::Object(_) | Value::Array(_) => {
                        out.push_str(&format!("{}{}:\n", pad, k));
                        emit(val, indent + 2, out);
                    }
                    _ => out.push_str(&format!("{}{}: {}\n", pad, k, yaml_scalar(&scalar(val)))),
                }
            }
        }
        Value::Array(items) => {
            for item in items {
                match item {
                    Value::Object(m) if m.is_empty() => out.push_str(&format!("{}- {{}}\n", pad)),
                    Value::Array(a) if a.is_empty() => out.push_str(&format!("{}- []\n", pad)),
                    Value::Object(_) => {
                        let mut inner = String::new();
                        emit(item, indent + 2, &mut inner);
                        let mut lines = inner.lines();
                        if let Some(first) = lines.next() {
                            out.push_str(&format!("{}- {}\n", pad, first.trim_start()));
                            for l in lines {
                                out.push_str(&format!("{}\n", l));
                            }
                        }
                    }
                    _ => out.push_str(&format!("{}- {}\n", pad, yaml_scalar(&scalar(item)))),
                }
            }
        }
        _ => out.push_str(&format!("{}{}\n", pad, yaml_scalar(&scalar(v)))),
    }
}

fn scalar(v: &Value) -> String {
    match v {
        Value::String(s) => s.clone(),
        Value::Bool(b) => b.to_string(),
        Value::Number(n) => n.to_string(),
        other => other.to_string(),
    }
}

fn clash_proxy(p: &Proxy) -> Option<Value> {
    let mut m = Map::new();
    let name = p.name.clone().unwrap_or_default();
    m.insert("name".into(), json!(name));
    m.insert("type".into(), json!(p.kind));
    m.insert("server".into(), json!(p.server));
    m.insert("port".into(), json!(p.port));
    let net = net_of(p);
    match p.kind.as_str() {
        "vless" => {
            m.insert("uuid".into(), json!(p.uuid.clone().unwrap_or_default()));
            m.insert("udp".into(), json!(true));
            if net != "tcp" {
                m.insert("network".into(), json!(net));
            }
            if let Some(f) = &p.flow {
                m.insert("flow".into(), json!(f));
            }
        }
        "vmess" => {
            m.insert("uuid".into(), json!(p.uuid.clone().unwrap_or_default()));
            m.insert("alterId".into(), json!(p.alter_id.unwrap_or(0)));
            m.insert(
                "cipher".into(),
                json!(p.cipher.clone().unwrap_or_else(|| "auto".into())),
            );
            m.insert("udp".into(), json!(true));
            if net != "tcp" {
                m.insert("network".into(), json!(net));
            }
        }
        "trojan" => {
            m.insert(
                "password".into(),
                json!(p.password.clone().unwrap_or_default()),
            );
            m.insert("udp".into(), json!(true));
        }
        "ss" => {
            m.insert("cipher".into(), json!(p.cipher.clone().unwrap_or_default()));
            m.insert(
                "password".into(),
                json!(p.password.clone().unwrap_or_default()),
            );
            m.insert("udp".into(), json!(true));
        }
        "hysteria2" => {
            m.insert(
                "password".into(),
                json!(p.password.clone().unwrap_or_default()),
            );
        }
        "tuic" => {
            m.insert("uuid".into(), json!(p.uuid.clone().unwrap_or_default()));
            m.insert(
                "password".into(),
                json!(p.password.clone().unwrap_or_default()),
            );
        }
        "anytls" => {
            m.insert(
                "password".into(),
                json!(p.password.clone().unwrap_or_default()),
            );
        }
        _ => return None,
    }
    if p.tls || matches!(p.kind.as_str(), "hysteria2" | "tuic" | "anytls") {
        m.insert("tls".into(), json!(true));
        if let Some(s) = &p.sni {
            m.insert("sni".into(), json!(s));
            m.insert("servername".into(), json!(s));
        }
        if let Some(fp) = &p.fingerprint {
            m.insert("client-fingerprint".into(), json!(fp));
        }
        if !p.alpn.is_empty() {
            m.insert("alpn".into(), json!(p.alpn));
        }
        if p.skip_cert_verify {
            m.insert("skip-cert-verify".into(), json!(true));
        }
        if let Some(r) = &p.reality {
            m.insert(
                "reality-opts".into(),
                json!({"public-key": r.public_key, "short-id": r.short_id}),
            );
        }
    }
    match net.as_str() {
        "ws" | "httpupgrade" => {
            if let Some(ws) = &p.ws {
                m.insert(
                    "ws-opts".into(),
                    json!({"path": ws.path, "headers": ws.headers}),
                );
            }
        }
        "grpc" => {
            if let Some(g) = &p.grpc {
                m.insert(
                    "grpc-opts".into(),
                    json!({"grpc-service-name": g.service_name}),
                );
            }
        }
        "xhttp" => {
            if let Some(x) = &p.xhttp {
                let mut xo = Map::new();
                xo.insert("path".into(), json!(x.path));
                xo.insert("mode".into(), json!(x.mode));
                if let Some(h) = &x.host {
                    xo.insert("host".into(), json!(h));
                }
                m.insert("xhttp-opts".into(), Value::Object(xo));
            }
        }
        _ => {}
    }
    Some(Value::Object(m))
}

pub fn to_clash(proxies: &[Proxy]) -> String {
    let list: Vec<Value> = proxies.iter().filter_map(clash_proxy).collect();
    let names: Vec<Value> = list.iter().filter_map(|v| v.get("name").cloned()).collect();
    let doc = json!({
        "mixed-port": 7890,
        "allow-lan": false,
        "mode": "rule",
        "log-level": "info",
        "proxies": list,
        "proxy-groups": [{"name": "PROXY", "type": "select", "proxies": names}],
        "rules": ["MATCH,PROXY"],
    });
    let mut out = String::new();
    emit(&doc, 0, &mut out);
    out
}

// ---------------------------------------------------------------------------
// sing-box json

fn tls_block(p: &Proxy) -> Option<Value> {
    if !(p.tls || matches!(p.kind.as_str(), "hysteria2" | "tuic" | "anytls")) {
        return None;
    }
    let mut t = Map::new();
    t.insert("enabled".into(), json!(true));
    if let Some(s) = &p.sni {
        t.insert("server_name".into(), json!(s));
    }
    if p.skip_cert_verify {
        t.insert("insecure".into(), json!(true));
    }
    if !p.alpn.is_empty() {
        t.insert("alpn".into(), json!(p.alpn));
    }
    if let Some(fp) = &p.fingerprint {
        t.insert("utls".into(), json!({"enabled": true, "fingerprint": fp}));
    }
    if let Some(r) = &p.reality {
        t.insert(
            "reality".into(),
            json!({"enabled": true, "public_key": r.public_key, "short_id": r.short_id}),
        );
    }
    Some(Value::Object(t))
}

fn singbox_outbound(p: &Proxy) -> Option<Value> {
    let tag = p.name.clone().unwrap_or_default();
    let mut m = Map::new();
    m.insert("tag".into(), json!(tag));
    m.insert("server".into(), json!(p.server));
    m.insert("server_port".into(), json!(p.port));
    let net = net_of(p);
    match p.kind.as_str() {
        "vless" => {
            m.insert("type".into(), json!("vless"));
            m.insert("uuid".into(), json!(p.uuid.clone().unwrap_or_default()));
        }
        "vmess" => {
            m.insert("type".into(), json!("vmess"));
            m.insert("uuid".into(), json!(p.uuid.clone().unwrap_or_default()));
            m.insert("security".into(), json!("auto"));
            m.insert("alter_id".into(), json!(p.alter_id.unwrap_or(0)));
        }
        "trojan" => {
            m.insert("type".into(), json!("trojan"));
            m.insert(
                "password".into(),
                json!(p.password.clone().unwrap_or_default()),
            );
        }
        "ss" => {
            m.insert("type".into(), json!("shadowsocks"));
            m.insert("method".into(), json!(p.cipher.clone().unwrap_or_default()));
            m.insert(
                "password".into(),
                json!(p.password.clone().unwrap_or_default()),
            );
        }
        "hysteria2" => {
            m.insert("type".into(), json!("hysteria2"));
            m.insert(
                "password".into(),
                json!(p.password.clone().unwrap_or_default()),
            );
        }
        "tuic" => {
            m.insert("type".into(), json!("tuic"));
            m.insert("uuid".into(), json!(p.uuid.clone().unwrap_or_default()));
            m.insert(
                "password".into(),
                json!(p.password.clone().unwrap_or_default()),
            );
        }
        "anytls" => {
            m.insert("type".into(), json!("anytls"));
            m.insert(
                "password".into(),
                json!(p.password.clone().unwrap_or_default()),
            );
        }
        _ => return None,
    }
    if let Some(t) = tls_block(p) {
        m.insert("tls".into(), t);
    }
    // sing-box transports: ws / grpc / http; xhttp is not supported -> skip the node
    match net.as_str() {
        "ws" => {
            let mut t = Map::new();
            t.insert("type".into(), json!("ws"));
            if let Some(ws) = &p.ws {
                t.insert("path".into(), json!(ws.path));
                t.insert("headers".into(), json!(ws.headers));
            }
            m.insert("transport".into(), Value::Object(t));
        }
        "grpc" => {
            let mut t = Map::new();
            t.insert("type".into(), json!("grpc"));
            if let Some(g) = &p.grpc {
                t.insert("service_name".into(), json!(g.service_name));
            }
            m.insert("transport".into(), Value::Object(t));
        }
        "xhttp" => return None,
        _ => {}
    }
    Some(Value::Object(m))
}

pub fn to_singbox(proxies: &[Proxy]) -> String {
    let outs: Vec<Value> = proxies.iter().filter_map(singbox_outbound).collect();
    let tags: Vec<Value> = outs.iter().filter_map(|v| v.get("tag").cloned()).collect();
    let mut all = vec![json!({"type": "selector", "tag": "proxy", "outbounds": tags})];
    all.extend(outs);
    all.push(json!({"type": "direct", "tag": "direct"}));
    let doc = json!({
        "log": {"level": "warn"},
        "inbounds": [{"type": "mixed", "tag": "mixed-in", "listen": "127.0.0.1", "listen_port": 2080}],
        "outbounds": all,
    });
    serde_json::to_string_pretty(&doc).unwrap()
}

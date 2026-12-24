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

/// IPv6 literals need brackets inside a URI authority.
fn host_uri(h: &str) -> String {
    if h.contains(':') && !h.starts_with('[') {
        format!("[{h}]")
    } else {
        h.to_string()
    }
}

pub fn link(p: &Proxy) -> Option<String> {
    let name = enc(p.name.as_deref().unwrap_or(""));
    let net = net_of(p);
    if net == "http1" {
        // no URL form: `type=http` means h2 (Xray), and vmess has no http1
        return None;
    }
    // the share-link schemes know Xray's name "http"; "h2" is mihomo's
    let link_net = if net == "h2" { "http" } else { net.as_str() };
    let mut q: Vec<(&str, String)> = vec![("type", link_net.to_string())];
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
        "http" | "h2" => {
            if let Some(h) = &p.http {
                q.push(("path", h.path.clone()));
                if !h.host.is_empty() {
                    q.push(("host", h.host.clone()));
                }
            }
        }
        _ => {}
    }
    match p.kind.as_str() {
        "vless" => {
            // flow (xtls-rprx-vision) is mandatory for many Reality nodes
            if let Some(f) = &p.flow {
                q.push(("flow", f.clone()));
            }
            q.push(("encryption", "none".into()));
            Some(format!(
                "vless://{}@{}:{}?{}#{}",
                p.uuid.clone().unwrap_or_default(),
                host_uri(&p.server),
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
            // the vmess share link names HTTP/2 "h2", not "http"
            m.insert(
                "net".into(),
                json!(if net == "http" { "h2" } else { net.as_str() }),
            );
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
            // only the options of the actual transport: dedup can leave a
            // ws-opts next to an http-opts on the same node
            match net.as_str() {
                "ws" | "httpupgrade" => {
                    if let Some(ws) = &p.ws {
                        m.insert("path".into(), json!(ws.path));
                        if let Some(Value::String(h)) = ws.headers.get("Host") {
                            m.insert("host".into(), json!(h));
                        }
                    }
                }
                "http" | "h2" => {
                    if let Some(h) = &p.http {
                        m.insert("path".into(), json!(h.path));
                        if !h.host.is_empty() {
                            m.insert("host".into(), json!(h.host));
                        }
                    }
                }
                // the vmess link carries the gRPC service name in `path`
                "grpc" => {
                    if let Some(g) = &p.grpc {
                        m.insert("path".into(), json!(g.service_name));
                    }
                }
                "xhttp" => {
                    if let Some(x) = &p.xhttp {
                        m.insert("path".into(), json!(x.path));
                        m.insert("mode".into(), json!(x.mode));
                        if let Some(h) = &x.host {
                            m.insert("host".into(), json!(h));
                        }
                        if let Some(extra) = &x.extra {
                            m.insert("extra".into(), json!(extra.to_string()));
                        }
                    }
                }
                _ => {}
            }
            Some("vmess://".to_string() + &b64_encode(&Value::Object(m).to_string()))
        }
        "trojan" => {
            // the trojan parser treats a missing security as TLS: a plaintext
            // node must say none, or it comes back as TLS
            if !p.tls {
                q.push(("security", "none".into()));
            }
            Some(format!(
                "trojan://{}@{}:{}?{}#{}",
                enc(p.password.as_deref().unwrap_or("")),
                host_uri(&p.server),
                p.port,
                query(&q),
                name
            ))
        }
        "ss" => {
            let creds = b64_encode(&format!(
                "{}:{}",
                p.cipher.clone().unwrap_or_default(),
                p.password.clone().unwrap_or_default()
            ));
            Some(format!(
                "ss://{}@{}:{}#{}",
                creds,
                host_uri(&p.server),
                p.port,
                name
            ))
        }
        "hysteria2" => {
            let mut hq: Vec<(&str, String)> = vec![];
            if let Some(s) = &p.sni {
                hq.push(("sni", s.clone()));
            }
            if !p.alpn.is_empty() {
                hq.push(("alpn", p.alpn.join(",")));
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
                host_uri(&p.server),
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
            if !p.alpn.is_empty() {
                tq.push(("alpn", p.alpn.join(",")));
            }
            tq.push((
                "insecure",
                if p.skip_cert_verify { "1" } else { "0" }.into(),
            ));
            Some(format!(
                "tuic://{}:{}@{}:{}?{}#{}",
                p.uuid.clone().unwrap_or_default(),
                enc(p.password.as_deref().unwrap_or("")),
                host_uri(&p.server),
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
            if !p.alpn.is_empty() {
                aq.push(("alpn", p.alpn.join(",")));
            }
            aq.push((
                "insecure",
                if p.skip_cert_verify { "1" } else { "0" }.into(),
            ));
            Some(format!(
                "anytls://{}@{}:{}?{}#{}",
                enc(p.password.as_deref().unwrap_or("")),
                host_uri(&p.server),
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

/// Always double-quote and escape: a bare scalar could be a YAML keyword
/// (`true`, `null`), a number or a reserved indicator, and names are untrusted.
fn yaml_scalar(s: &str) -> String {
    let mut q = String::from("\"");
    for c in s.chars() {
        match c {
            '\\' => q.push_str("\\\\"),
            '"' => q.push_str("\\\""),
            '\n' => q.push_str("\\n"),
            '\r' => q.push_str("\\r"),
            '\t' => q.push_str("\\t"),
            // line/paragraph separators and a BOM are printable to Rust but
            // breaks (or errors) in YAML 1.1 parsers like go-yaml
            c if c.is_control()
                || matches!(
                    c,
                    '\u{2028}' | '\u{2029}' | '\u{FEFF}' | '\u{FFFE}' | '\u{FFFF}'
                ) =>
            {
                q.push_str(&format!("\\u{:04x}", c as u32))
            }
            c => q.push(c),
        }
    }
    q.push('"');
    q
}

/// Object key: plain when obviously safe, quoted/escaped otherwise (header
/// names can come from untrusted sources).
fn yaml_key(k: &str) -> String {
    let first_ok = k
        .chars()
        .next()
        .is_some_and(|c| c.is_ascii_alphabetic() || c == '_');
    let rest_ok = k
        .chars()
        .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.'));
    let keyword = matches!(
        k.to_ascii_lowercase().as_str(),
        "true" | "false" | "null" | "yes" | "no" | "on" | "off" | "~"
    );
    if first_ok && rest_ok && !keyword {
        k.to_string()
    } else {
        yaml_scalar(k)
    }
}

fn emit(v: &Value, indent: usize, out: &mut String) {
    let pad = " ".repeat(indent);
    match v {
        Value::Object(m) => {
            for (k, val) in m {
                // keys can come from untrusted sources (ws header names)
                let key = yaml_key(k);
                match val {
                    Value::Object(inner) if inner.is_empty() => {
                        out.push_str(&format!("{}{}: {{}}\n", pad, key))
                    }
                    Value::Array(inner) if inner.is_empty() => {
                        out.push_str(&format!("{}{}: []\n", pad, key))
                    }
                    Value::Object(_) | Value::Array(_) => {
                        out.push_str(&format!("{}{}:\n", pad, key));
                        emit(val, indent + 2, out);
                    }
                    _ => out.push_str(&format!("{}{}: {}\n", pad, key, yaml_inline(val))),
                }
            }
        }
        Value::Array(items) => {
            for item in items {
                match item {
                    Value::Object(m) if m.is_empty() => out.push_str(&format!("{}- {{}}\n", pad)),
                    Value::Array(a) if a.is_empty() => out.push_str(&format!("{}- []\n", pad)),
                    Value::Object(_) | Value::Array(_) => {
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
                    _ => out.push_str(&format!("{}- {}\n", pad, yaml_inline(item))),
                }
            }
        }
        _ => out.push_str(&format!("{}{}\n", pad, yaml_inline(v))),
    }
}

/// Inline scalar: strings are quoted and escaped, other JSON scalars keep their
/// YAML type (`true`, `443`, `null`) - quoting a bool would make it a string.
fn yaml_inline(v: &Value) -> String {
    match v {
        Value::String(s) => yaml_scalar(s),
        Value::Bool(b) => b.to_string(),
        Value::Number(n) => n.to_string(),
        Value::Null => "null".into(),
        other => yaml_scalar(&other.to_string()),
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
            if net != "tcp" {
                // mihomo picks the transport from `network`, not from *-opts
                m.insert("network".into(), json!(net));
            }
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
        // reality needs uTLS: default to chrome exactly like the probe and
        // the sing-box output do, so the three do not disagree
        let fp = p
            .fingerprint
            .as_deref()
            .filter(|f| !f.is_empty())
            .or_else(|| p.reality.as_ref().map(|_| "chrome"));
        if let Some(fp) = fp {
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
        "ws" => {
            if let Some(ws) = &p.ws {
                m.insert(
                    "ws-opts".into(),
                    json!({"path": ws.path, "headers": ws.headers}),
                );
            }
        }
        // mihomo has no httpupgrade network, but its ws transport can do the
        // HTTP-upgrade handshake (ws-opts.v2ray-http-upgrade), so the node is
        // kept instead of being silently downgraded to TCP. Only protocols
        // with a ws transport get the keys.
        "httpupgrade" if matches!(p.kind.as_str(), "vless" | "vmess" | "trojan") => {
            let mut opts = Map::new();
            if let Some(ws) = &p.ws {
                opts.insert("path".into(), json!(ws.path));
                opts.insert("headers".into(), json!(ws.headers));
            }
            opts.insert("v2ray-http-upgrade".into(), json!(true));
            m.insert("network".into(), json!("ws"));
            m.insert("ws-opts".into(), Value::Object(opts));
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
            // mihomo implements xhttp only for vless: elsewhere it would
            // silently fall back to TCP
            if p.kind != "vless" {
                return None;
            }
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
        "http" | "h2" => {
            // mihomo supports HTTP/2 only for vless/vmess; on any other
            // protocol it would silently fall back to TCP, so skip the node
            if !matches!(p.kind.as_str(), "vless" | "vmess") {
                return None;
            }
            let h = p.http.clone().unwrap_or_default();
            let mut ho = Map::new();
            ho.insert("path".into(), json!(h.path));
            if !h.host.is_empty() {
                ho.insert("host".into(), json!([h.host]));
            }
            m.insert("network".into(), json!("h2"));
            m.insert("h2-opts".into(), Value::Object(ho));
        }
        "http1" => {
            // mihomo's HTTP/1.1 masking, kept for Clash round trips; the Xray
            // probe cannot test it, so it never reaches a published artifact
            if !matches!(p.kind.as_str(), "vless" | "vmess") {
                return None;
            }
            let h = p.http.clone().unwrap_or_default();
            let mut ho = Map::new();
            if !h.method.is_empty() {
                ho.insert("method".into(), json!(h.method));
            }
            ho.insert("path".into(), json!([h.path]));
            let mut headers = h.headers;
            // mihomo reads the vhost from headers.Host, so an imported header
            // wins over the model's host - never overwrite it
            if !h.host.is_empty() && !headers.contains_key("Host") {
                headers.insert("Host".into(), json!([h.host]));
            }
            if !headers.is_empty() {
                ho.insert("headers".into(), Value::Object(headers));
            }
            m.insert("network".into(), json!("http"));
            m.insert("http-opts".into(), Value::Object(ho));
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
    if let Some(fp) = p.fingerprint.as_deref().filter(|f| !f.is_empty()) {
        t.insert("utls".into(), json!({"enabled": true, "fingerprint": fp}));
    } else if p.reality.is_some() {
        // sing-box refuses reality without uTLS ("uTLS is required by reality
        // client") and would fail the WHOLE profile: use the same default
        // fingerprint the Xray probe assumes
        t.insert(
            "utls".into(),
            json!({"enabled": true, "fingerprint": "chrome"}),
        );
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
            // xtls-rprx-vision must survive, or the node cannot connect - but
            // sing-box accepts only that exact value over plain TCP: anything
            // else (e.g. the -udp443 variant) fails the whole profile load
            if net == "tcp" && p.flow.as_deref() == Some("xtls-rprx-vision") {
                m.insert("flow".into(), json!("xtls-rprx-vision"));
            }
        }
        "vmess" => {
            m.insert("type".into(), json!("vmess"));
            m.insert("uuid".into(), json!(p.uuid.clone().unwrap_or_default()));
            // keep the source method instead of flattening it to auto
            m.insert(
                "security".into(),
                json!(p.cipher.clone().unwrap_or_else(|| "auto".into())),
            );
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
    // sing-box transports: ws / grpc / http; anything else is skipped, never
    // silently downgraded to plain TCP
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
        "http" | "h2" => {
            // the v2ray transports exist only on vless/vmess/trojan
            if !matches!(p.kind.as_str(), "vless" | "vmess" | "trojan") {
                return None;
            }
            let mut t = Map::new();
            t.insert("type".into(), json!("http"));
            if let Some(h) = &p.http {
                t.insert("path".into(), json!(h.path));
                if !h.host.is_empty() {
                    t.insert("host".into(), json!([h.host]));
                }
            }
            m.insert("transport".into(), Value::Object(t));
        }
        // HTTP/1.1 masking has no sing-box transport (its http is h2)
        "xhttp" | "httpupgrade" | "http1" => return None,
        _ if net != "tcp" => return None,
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

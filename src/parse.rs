//! Share-link parsing: base64 / plain link lists -> normalized proxies.
//!
//! Supported schemes: vless, vmess, trojan, ss, hysteria2 (hy2), tuic, anytls.
//! Everything else (socks/http/https/ssr/hysteria v1, ...) is dropped.

use crate::model::{GrpcOpts, HttpOpts, Proxy, RealityOpts, WsOpts, XhttpOpts};
use base64::Engine;
use base64::engine::general_purpose::{STANDARD as B64, URL_SAFE as B64_URL};
use serde_json::Value;

pub fn b64_decode(s: &str) -> Option<Vec<u8>> {
    let compact: String = s.chars().filter(|c| !c.is_whitespace()).collect();
    let padded = format!("{}{}", compact, "=".repeat((4 - compact.len() % 4) % 4));
    B64.decode(padded.as_bytes())
        .or_else(|_| B64_URL.decode(padded.as_bytes()))
        .ok()
}

pub fn b64_encode(s: &str) -> String {
    B64.encode(s.as_bytes())
}

// percent_decode lives with the link parser
pub(crate) fn percent_decode(s: &str) -> String {
    let bytes = s.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        // RFC 3986: % HEXDIG HEXDIG - from_str_radix alone would also accept
        // a sign ("%+A")
        if bytes[i] == b'%'
            && i + 2 < bytes.len()
            && bytes[i + 1].is_ascii_hexdigit()
            && bytes[i + 2].is_ascii_hexdigit()
        {
            let digit = |b: u8| (b as char).to_digit(16).unwrap_or(0) as u8;
            out.push(digit(bytes[i + 1]) * 16 + digit(bytes[i + 2]));
            i += 3;
            continue;
        }
        out.push(bytes[i]);
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

struct Parts {
    user: String,
    host: String,
    port: u16,
    query: Vec<(String, String)>,
    name: String,
}

impl Parts {
    fn q(&self, key: &str) -> Option<&str> {
        self.query
            .iter()
            .find(|(k, _)| k == key)
            .map(|(_, v)| v.as_str())
    }
}

/// `host[:port]` or `[v6][:port]` -> (host without brackets, port).
fn split_host_port(s: &str) -> Option<(String, u16)> {
    if let Some(rest) = s.strip_prefix('[') {
        let (host, tail) = rest.split_once(']')?;
        let port = match tail {
            "" => 443,
            _ => tail.strip_prefix(':')?.parse().ok()?,
        };
        return Some((host.to_string(), port));
    }
    match s.rsplit_once(':') {
        Some((h, p)) => Some((h.to_string(), p.parse().ok()?)),
        None => Some((s.to_string(), 443)),
    }
}

/// `userinfo@host[:port][/path][?query][#name]`
fn split_rest(rest: &str) -> Option<Parts> {
    let (rest, name) = match rest.split_once('#') {
        Some((a, b)) => (a, percent_decode(b)),
        None => (rest, String::new()),
    };
    let (rest, query) = match rest.split_once('?') {
        Some((a, b)) => (a, parse_query(b)),
        None => (rest, Vec::new()),
    };
    let (user, hostport) = match rest.rsplit_once('@') {
        Some((u, h)) => (percent_decode(u), h),
        None => (String::new(), rest),
    };
    let hostport = hostport.split('/').next().unwrap_or("");
    let (host, port) = split_host_port(hostport)?;
    if host.is_empty() {
        return None;
    }
    Some(Parts {
        user,
        host,
        port,
        query,
        name,
    })
}

fn parse_query(q: &str) -> Vec<(String, String)> {
    q.split('&')
        .map(|kv| {
            let (k, v) = kv.split_once('=').unwrap_or((kv, ""));
            (percent_decode(k), percent_decode(v))
        })
        .collect()
}

fn alpn_of(p: &Parts) -> Vec<String> {
    p.q("alpn")
        .map(|v| {
            v.split(',')
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty())
                .collect()
        })
        .unwrap_or_default()
}

fn transport(p: &Parts, proxy: &mut Proxy) {
    let net = p.q("type").unwrap_or("tcp");
    proxy.network = Some(net.to_string());
    match net {
        "ws" | "httpupgrade" => {
            let path = p.q("path").unwrap_or("/").to_string();
            let mut headers = serde_json::Map::new();
            if let Some(h) = p.q("host") {
                headers.insert("Host".into(), Value::String(h.to_string()));
            }
            proxy.ws = Some(WsOpts { path, headers });
        }
        "grpc" => {
            proxy.grpc = Some(GrpcOpts {
                service_name: p.q("serviceName").unwrap_or("").to_string(),
            });
        }
        "xhttp" => {
            let extra = p
                .q("extra")
                .and_then(|e| serde_json::from_str::<Value>(e).ok());
            proxy.xhttp = Some(XhttpOpts {
                path: p.q("path").unwrap_or("/").to_string(),
                host: p.q("host").map(str::to_string),
                mode: p.q("mode").unwrap_or("auto").to_string(),
                extra,
            });
        }
        "http" | "h2" => {
            proxy.http = Some(HttpOpts {
                path: p.q("path").unwrap_or("/").to_string(),
                host: p.q("host").unwrap_or("").to_string(),
                ..Default::default()
            });
        }
        _ => {}
    }
}

/// True when a link marks certificate verification as disabled (mihomo and
/// Xray write `1`/`true` under several names).
fn insecure(p: &Parts) -> bool {
    ["allowInsecure", "insecure", "allow_insecure"]
        .iter()
        .any(|k| {
            p.q(k)
                .is_some_and(|v| v == "1" || v.eq_ignore_ascii_case("true"))
        })
}

fn tls_of(p: &Parts, proxy: &mut Proxy) {
    let security = p.q("security").unwrap_or("");
    if security == "tls" || security == "xtls" {
        proxy.tls = true;
    } else if security == "reality" {
        proxy.tls = true;
        proxy.reality = Some(RealityOpts {
            public_key: p.q("pbk").unwrap_or("").to_string(),
            short_id: p.q("sid").unwrap_or("").to_string(),
        });
    }
    if proxy.tls {
        proxy.sni = p.q("sni").or_else(|| p.q("host")).map(str::to_string);
        proxy.alpn = alpn_of(p);
        // an empty fp= must not beat the default fingerprint downstream
        proxy.fingerprint = p.q("fp").filter(|s| !s.is_empty()).map(str::to_string);
    }
    // never published: the pool policy rejects it. Reality authenticates the
    // server with its own key and ignores the TLS verification flags, so a
    // template `insecure=1` there does not make the node insecure.
    proxy.skip_cert_verify = proxy.reality.is_none() && insecure(p);
}

pub fn parse_link(line: &str) -> Option<Proxy> {
    let (scheme, rest) = line.split_once("://")?;
    let scheme = scheme.to_ascii_lowercase();
    match scheme.as_str() {
        "vless" => {
            let p = split_rest(rest)?;
            let mut proxy = Proxy {
                kind: "vless".into(),
                server: p.host.clone(),
                port: p.port,
                name: name_opt(&p.name),
                uuid: Some(p.user.clone()),
                password: None,
                cipher: None,
                network: None,
                tls: false,
                sni: None,
                alpn: vec![],
                fingerprint: None,
                skip_cert_verify: false,
                reality: None,
                ws: None,
                grpc: None,
                http: None,
                xhttp: None,
                flow: p.q("flow").map(str::to_string),
                alter_id: None,
                source: None,
            };
            tls_of(&p, &mut proxy);
            transport(&p, &mut proxy);
            Some(proxy)
        }
        "vmess" => {
            let raw = b64_decode(rest)?;
            let v: Value = serde_json::from_slice(&raw).ok()?;
            let s = |k: &str| v.get(k).and_then(Value::as_str).unwrap_or("").to_string();
            let port = v
                .get("port")
                .and_then(|x| {
                    x.as_str()
                        .map(|s| s.to_string())
                        .or_else(|| x.as_u64().map(|n| n.to_string()))
                })
                .and_then(|s| s.parse::<u16>().ok())?;
            let net = match s("net").as_str() {
                "" => "tcp".to_string(),
                "h2" => "http".to_string(),
                other => other.to_string(),
            };
            let mut proxy = Proxy {
                kind: "vmess".into(),
                server: s("add"),
                port,
                name: name_opt(&s("ps")),
                uuid: Some(s("id")),
                password: None,
                cipher: Some(if s("scy").is_empty() {
                    "auto".into()
                } else {
                    s("scy")
                }),
                network: Some(net),
                tls: s("tls") == "tls",
                sni: None,
                alpn: vec![],
                fingerprint: None,
                skip_cert_verify: false,
                reality: None,
                ws: None,
                grpc: None,
                http: None,
                xhttp: None,
                flow: None,
                alter_id: v.get("aid").and_then(|a| {
                    a.as_str()
                        .and_then(|x| x.parse().ok())
                        .or_else(|| a.as_u64().map(|n| n as u32))
                }),
                source: None,
            };
            if proxy.server.is_empty() {
                return None;
            }
            if proxy.tls {
                let sni = s("sni");
                let host = s("host");
                proxy.sni = Some(if !sni.is_empty() {
                    sni
                } else if !host.is_empty() {
                    host
                } else {
                    proxy.server.clone()
                });
                let alpn = s("alpn");
                if !alpn.is_empty() {
                    proxy.alpn = alpn.split(',').map(|x| x.trim().to_string()).collect();
                }
                let fp = s("fp");
                if !fp.is_empty() {
                    proxy.fingerprint = Some(fp);
                }
            }
            // never published: the pool policy rejects it
            let truthy = |k: &str| match v.get(k) {
                Some(Value::Bool(b)) => *b,
                Some(Value::String(s)) => s == "1" || s.eq_ignore_ascii_case("true"),
                Some(Value::Number(n)) => n.as_u64() == Some(1),
                _ => false,
            };
            proxy.skip_cert_verify = truthy("allowInsecure")
                || truthy("insecure")
                || v.get("verify_cert").and_then(Value::as_bool) == Some(false);
            match proxy.network.as_deref() {
                Some("ws") | Some("httpupgrade") => {
                    let mut headers = serde_json::Map::new();
                    if !s("host").is_empty() {
                        headers.insert("Host".into(), Value::String(s("host")));
                    }
                    proxy.ws = Some(WsOpts {
                        path: if s("path").is_empty() {
                            "/".into()
                        } else {
                            s("path")
                        },
                        headers,
                    });
                }
                Some("grpc") => {
                    proxy.grpc = Some(GrpcOpts {
                        service_name: s("path"),
                    });
                }
                Some("xhttp") => {
                    let extra = if s("extra").is_empty() {
                        None
                    } else {
                        serde_json::from_str(&s("extra")).ok()
                    };
                    proxy.xhttp = Some(XhttpOpts {
                        path: if s("path").is_empty() {
                            "/".into()
                        } else {
                            s("path")
                        },
                        host: if s("host").is_empty() {
                            None
                        } else {
                            Some(s("host"))
                        },
                        mode: if s("mode").is_empty() {
                            "auto".into()
                        } else {
                            s("mode")
                        },
                        extra,
                    });
                }
                Some("http") => {
                    proxy.http = Some(HttpOpts {
                        path: if s("path").is_empty() {
                            "/".into()
                        } else {
                            s("path")
                        },
                        host: s("host"),
                        ..Default::default()
                    });
                }
                _ => {}
            }
            Some(proxy)
        }
        "trojan" => {
            let p = split_rest(rest)?;
            let mut proxy = Proxy {
                kind: "trojan".into(),
                server: p.host.clone(),
                port: p.port,
                name: name_opt(&p.name),
                uuid: None,
                password: Some(p.user.clone()),
                cipher: None,
                network: None,
                tls: p.q("security") != Some("none"),
                sni: None,
                alpn: vec![],
                fingerprint: None,
                skip_cert_verify: insecure(&p),
                reality: None,
                ws: None,
                grpc: None,
                http: None,
                xhttp: None,
                flow: None,
                alter_id: None,
                source: None,
            };
            if proxy.tls {
                proxy.sni = p
                    .q("sni")
                    .or_else(|| p.q("peer"))
                    .or_else(|| p.q("host"))
                    .map(str::to_string);
                proxy.alpn = alpn_of(&p);
                // an empty fp= must not beat the default fingerprint downstream
                proxy.fingerprint = p.q("fp").filter(|s| !s.is_empty()).map(str::to_string);
            }
            transport(&p, &mut proxy);
            Some(proxy)
        }
        "ss" => {
            // ss://BASE64(method:password)@host:port  or  ss://BASE64(method:password@host:port)
            let (head, tail) = match rest.split_once('#') {
                Some((a, b)) => (a, Some(percent_decode(b))),
                None => (rest, None),
            };
            let name = tail.and_then(|n| name_opt(&n));
            // Normalize both encodings to "method:password@host:port".
            let decoded = if let Some(at) = head.rfind('@') {
                let user = String::from_utf8_lossy(&b64_decode(&head[..at])?).into_owned();
                let hostport = head[at + 1..].split('/').next().unwrap_or("");
                format!("{user}@{hostport}")
            } else {
                String::from_utf8_lossy(&b64_decode(head)?).into_owned()
            };
            let (creds, hostport) = decoded.rsplit_once('@')?;
            let hostport = hostport.split('/').next().unwrap_or(hostport);
            let (method, password) = creds.split_once(':')?;
            let (host, port) = split_host_port(hostport)?;
            Some(Proxy {
                kind: "ss".into(),
                server: host,
                port,
                name,
                uuid: None,
                password: Some(password.to_string()),
                cipher: Some(method.to_string()),
                network: None,
                tls: false,
                sni: None,
                alpn: vec![],
                fingerprint: None,
                skip_cert_verify: false,
                reality: None,
                ws: None,
                grpc: None,
                http: None,
                xhttp: None,
                flow: None,
                alter_id: None,
                source: None,
            })
        }
        "hysteria2" | "hy2" => {
            let p = split_rest(rest)?;
            Some(Proxy {
                kind: "hysteria2".into(),
                server: p.host.clone(),
                port: p.port,
                name: name_opt(&p.name),
                uuid: None,
                password: Some(p.user.clone()),
                cipher: None,
                network: None,
                tls: true,
                sni: p.q("sni").map(str::to_string),
                alpn: alpn_of(&p),
                fingerprint: None,
                skip_cert_verify: insecure(&p),
                reality: None,
                ws: None,
                grpc: None,
                http: None,
                xhttp: None,
                flow: None,
                alter_id: None,
                source: None,
            })
        }
        "tuic" | "anytls" => {
            let p = split_rest(rest)?;
            let (uuid, password) = if scheme == "tuic" {
                match p.user.split_once(':') {
                    Some((u, pw)) => (Some(u.to_string()), Some(pw.to_string())),
                    None => (Some(p.user.clone()), None),
                }
            } else {
                (None, Some(p.user.clone()))
            };
            Some(Proxy {
                kind: scheme.clone(),
                server: p.host.clone(),
                port: p.port,
                name: name_opt(&p.name),
                uuid,
                password,
                cipher: None,
                network: None,
                tls: true,
                sni: p.q("sni").map(str::to_string),
                alpn: alpn_of(&p),
                fingerprint: None,
                skip_cert_verify: insecure(&p),
                reality: None,
                ws: None,
                grpc: None,
                http: None,
                xhttp: None,
                flow: None,
                alter_id: None,
                source: None,
            })
        }
        _ => None,
    }
}

fn name_opt(s: &str) -> Option<String> {
    if s.trim().is_empty() {
        None
    } else {
        Some(s.trim().to_string())
    }
}

/// Parse a whole source body (plain or base64 link list, JSON proxy list,
/// Clash/mihomo YAML profile, sing-box JSON config).
pub fn parse_source(text: &str) -> Vec<Proxy> {
    // A UTF-8 BOM is not whitespace: strip it or JSON/base64 detection fails.
    let trimmed = text.trim().trim_start_matches('\u{feff}').trim();
    let head: String = trimmed.chars().take(2000).collect();
    let body = if head.contains("://") {
        trimmed.to_string()
    } else {
        match b64_decode(trimmed) {
            // a BOM inside the encoded body (a Windows-edited file that was
            // then base64'd) would hide the JSON/YAML start from every parser
            Some(raw) => String::from_utf8_lossy(&raw)
                .trim_start_matches('\u{feff}')
                .to_string(),
            None => trimmed.to_string(),
        }
    };
    if let Some(list) = parse_proxy_json(&body)
        && !list.is_empty()
    {
        return list;
    }
    if let Some(list) = parse_singbox_json(&body)
        && !list.is_empty()
    {
        return list;
    }
    if let Some(list) = parse_clash_yaml(&body) {
        // An empty Clash result must not hide a link list in the same body.
        if !list.is_empty() {
            return list;
        }
    }
    body.lines().filter_map(|l| parse_link(l.trim())).collect()
}

/// A sing-box JSON config as a source: its proxy outbounds are converted.
fn parse_singbox_json(body: &str) -> Option<Vec<Proxy>> {
    let v: Value = serde_json::from_str(body.trim()).ok()?;
    let outs = v.get("outbounds")?.as_array()?;
    Some(outs.iter().filter_map(singbox_outbound).collect())
}

/// One sing-box outbound -> `Proxy` (the shared vocabulary). Non-proxy
/// outbounds (direct, block, dns, selector, urltest...) are skipped, and so is
/// a proxy whose transport this model cannot express (never downgraded).
fn singbox_outbound(o: &Value) -> Option<Proxy> {
    let kind = match o.get("type")?.as_str()? {
        "shadowsocks" => "ss",
        "vless" => "vless",
        "vmess" => "vmess",
        "trojan" => "trojan",
        "hysteria2" => "hysteria2",
        "tuic" => "tuic",
        "anytls" => "anytls",
        _ => return None,
    };
    let server = o.get("server")?.as_str()?.to_string();
    let port = match o.get("server_port")? {
        Value::Number(n) => u16::try_from(n.as_u64()?).ok()?,
        Value::String(s) => s.parse().ok()?,
        _ => return None,
    };
    let s = |k: &str| o.get(k).and_then(|x| x.as_str()).map(str::to_string);
    let mut p = Proxy {
        kind: kind.into(),
        server,
        port,
        name: s("tag"),
        uuid: s("uuid"),
        password: s("password"),
        // vmess calls it `security`, shadowsocks `method`
        cipher: if kind == "vmess" {
            s("security").or_else(|| s("method"))
        } else {
            s("method")
        },
        network: None,
        tls: false,
        sni: None,
        alpn: vec![],
        fingerprint: None,
        skip_cert_verify: false,
        reality: None,
        ws: None,
        grpc: None,
        http: None,
        xhttp: None,
        flow: s("flow"),
        alter_id: o.get("alter_id").and_then(|x| x.as_u64()).map(|n| n as u32),
        source: None,
    };
    if let Some(tls) = o
        .get("tls")
        .filter(|t| t.get("enabled").and_then(|e| e.as_bool()).unwrap_or(false))
    {
        p.tls = true;
        p.sni = tls
            .get("server_name")
            .and_then(|x| x.as_str())
            .map(str::to_string);
        p.skip_cert_verify = tls
            .get("insecure")
            .and_then(|x| x.as_bool())
            .unwrap_or(false);
        if let Some(alpn) = tls.get("alpn").and_then(|x| x.as_array()) {
            p.alpn = alpn
                .iter()
                .filter_map(|a| a.as_str().map(str::to_string))
                .collect();
        }
        p.fingerprint = tls
            .get("utls")
            .filter(|u| u.get("enabled").and_then(|e| e.as_bool()).unwrap_or(false))
            .and_then(|u| u.get("fingerprint"))
            .and_then(|x| x.as_str())
            .filter(|f| !f.is_empty())
            .map(str::to_string);
        if let Some(r) = tls
            .get("reality")
            .filter(|r| r.get("enabled").and_then(|e| e.as_bool()).unwrap_or(false))
        {
            p.reality = Some(RealityOpts {
                public_key: r
                    .get("public_key")
                    .and_then(|x| x.as_str())
                    .unwrap_or("")
                    .to_string(),
                short_id: r
                    .get("short_id")
                    .and_then(|x| x.as_str())
                    .unwrap_or("")
                    .to_string(),
            });
        }
    }
    if let Some(tr) = o.get("transport") {
        let net = tr.get("type").and_then(|x| x.as_str()).unwrap_or("");
        p.network = Some(net.to_string());
        match net {
            "ws" | "httpupgrade" => {
                let mut headers = serde_json::Map::new();
                if let Some(h) = tr.get("headers").and_then(|h| h.as_object()) {
                    for (k, v) in h {
                        if let Some(v) = v.as_str() {
                            headers.insert(k.clone(), Value::String(v.to_string()));
                        }
                    }
                }
                // httpupgrade carries the vhost in `host`, ws usually in headers
                if let Some(h) = tr.get("host").and_then(|x| x.as_str()) {
                    headers.insert("Host".into(), Value::String(h.to_string()));
                }
                p.ws = Some(WsOpts {
                    path: tr
                        .get("path")
                        .and_then(|x| x.as_str())
                        .unwrap_or("/")
                        .to_string(),
                    headers,
                });
            }
            "grpc" => {
                p.grpc = Some(GrpcOpts {
                    service_name: tr
                        .get("service_name")
                        .and_then(|x| x.as_str())
                        .unwrap_or("")
                        .to_string(),
                });
            }
            "http" => {
                // our own output and sing-box write host as a list
                let host = match tr.get("host") {
                    Some(Value::String(s)) => s.clone(),
                    Some(Value::Array(a)) => {
                        a.first().and_then(Value::as_str).unwrap_or("").to_string()
                    }
                    _ => String::new(),
                };
                p.http = Some(HttpOpts {
                    path: tr
                        .get("path")
                        .and_then(|x| x.as_str())
                        .unwrap_or("/")
                        .to_string(),
                    host,
                    ..Default::default()
                });
            }
            _ => return None,
        }
    }
    if p.server.is_empty() {
        return None;
    }
    // These protocols are TLS by nature; a config without TLS cannot work.
    if matches!(kind, "hysteria2" | "tuic" | "anytls") && !p.tls {
        return None;
    }
    let credentials = match kind {
        "vless" | "vmess" => p.uuid.as_deref().is_some_and(|u| !u.is_empty()),
        "ss" => p.cipher.is_some() && p.password.is_some(),
        "tuic" => p.uuid.is_some() && p.password.is_some(),
        _ => p.password.is_some(),
    };
    if !credentials {
        return None;
    }
    Some(p)
}

/// A Clash/mihomo profile (YAML): only the `proxies` list is used, every other
/// key (ports, groups, rules...) is ignored. Proxies use the same schema as the
/// artifact, so the existing `Proxy` model applies unchanged.
#[derive(serde::Deserialize)]
struct ClashDoc {
    #[serde(default)]
    proxies: Vec<Value>,
}

/// Does a line start a Clash-style mapping (block or flow form)?
fn looks_like_clash(body: &str) -> bool {
    if body.trim_start().starts_with('{') {
        return true;
    }
    body.lines().any(|l| {
        let l = l.trim_start();
        let l = l
            .strip_prefix('"')
            .or_else(|| l.strip_prefix('\''))
            .unwrap_or(l);
        let Some(rest) = l.strip_prefix("proxies") else {
            return false;
        };
        rest.trim_start().starts_with(':')
    })
}

/// Does the document use a YAML alias (`*name` referring to an earlier
/// `&name`)? Aliases make the parser materialize a full owned copy per
/// reference; its jump limit bounds the number of expansions, not the memory
/// they allocate (K aliases of an S-node anchor cost K*S nodes), so a tiny
/// malicious source could exhaust memory. Documents with aliases are refused.
///
/// Quote, comment, BOM and line-break aware (libyaml also breaks lines at CR,
/// NEL, LS and PS). A `*word` that does not refer to a declared anchor - e.g.
/// `DOMAIN-SUFFIX,*example.com` in a rule - is not an alias. Block scalars are
/// not tracked; text inside them can only cause a false positive.
fn has_alias(body: &str) -> bool {
    let mut anchors: std::collections::HashSet<String> = std::collections::HashSet::new();
    let mut chars = body.chars().peekable();
    let mut prev: Option<char> = None;
    let mut single = false;
    let mut double = false;
    while let Some(c) = chars.next() {
        if single {
            if c == '\'' {
                if chars.peek() == Some(&'\'') {
                    chars.next();
                } else {
                    single = false;
                }
            }
            prev = Some(c);
            continue;
        }
        if double {
            if c == '\\' {
                chars.next();
            } else if c == '"' {
                double = false;
            }
            prev = Some(c);
            continue;
        }
        match c {
            '\'' => {
                single = true;
                prev = Some(c);
                continue;
            }
            '"' => {
                double = true;
                prev = Some(c);
                continue;
            }
            '#' if prev.is_none_or(char::is_whitespace) => {
                for n in chars.by_ref() {
                    if is_yaml_break(n) {
                        break;
                    }
                }
                prev = Some('\n');
                continue;
            }
            _ => {}
        }
        if c == '\u{feff}' {
            // A BOM is skipped by the scanner, it does not reset the context.
            continue;
        }
        let node_start =
            prev.is_none_or(|p| matches!(p, ' ' | '\t' | '\n' | ':' | '-' | '[' | ',' | '{' | '?'));
        if node_start && (c == '&' || c == '*') {
            let mut name = String::new();
            while let Some(&n) = chars.peek() {
                if n.is_whitespace() || matches!(n, ',' | '[' | ']' | '{' | '}') {
                    break;
                }
                name.push(n);
                chars.next();
            }
            if !name.is_empty() {
                if c == '&' {
                    anchors.insert(name.clone());
                } else if anchors.contains(&name) {
                    return true;
                }
            }
            prev = name.chars().last().or(Some(c));
            continue;
        }
        prev = Some(if is_yaml_break(c) { '\n' } else { c });
    }
    false
}

fn is_yaml_break(c: char) -> bool {
    matches!(c, '\n' | '\r' | '\u{85}' | '\u{2028}' | '\u{2029}')
}

/// Tolerate the loose scalar types Clash profiles use before the strict
/// `Proxy` deserialization: `port: "443"`, `tls: "true"`, `tls: 1`.
fn normalize_proxy(mut v: Value) -> Value {
    let Some(obj) = v.as_object_mut() else {
        return v;
    };
    // mihomo uses weakly typed input: scalars are often numbers, a list may
    // be one comma string, a key may be null. A strict serde failure would
    // drop the whole node, so coerce the shapes mihomo accepts.
    for key in [
        "name",
        "uuid",
        "password",
        "cipher",
        "sni",
        "flow",
        "servername",
    ] {
        let coerced = match obj.get(key) {
            Some(Value::Number(n)) => Some(Value::String(n.to_string())),
            Some(Value::Bool(b)) => Some(Value::String(b.to_string())),
            _ => None,
        };
        if let Some(c) = coerced {
            obj.insert(key.into(), c);
        }
    }
    // vless/vmess in mihomo: the SNI is `servername`, there is no `sni`
    if !obj.contains_key("sni")
        && let Some(Value::String(sn)) = obj.get("servername")
    {
        let sn = sn.clone();
        obj.insert("sni".into(), Value::String(sn));
    }
    // a null means "not set" to mihomo, not "wrong type"
    for key in ["tls", "skip-cert-verify", "alpn", "alterId"] {
        if obj.get(key).is_some_and(|x| x.is_null()) {
            obj.remove(key);
        }
    }
    // trojan has no `tls` field in mihomo: TLS is implicit there
    if obj
        .get("type")
        .and_then(Value::as_str)
        .is_some_and(|t| t.eq_ignore_ascii_case("trojan"))
        && !obj.contains_key("tls")
    {
        obj.insert("tls".into(), Value::Bool(true));
    }
    // alterId is a number in the model but a string in some profiles
    if let Some(Value::String(s)) = obj.get("alterId")
        && let Ok(n) = s.trim().parse::<u32>()
    {
        obj.insert("alterId".into(), Value::Number(n.into()));
    }
    // alpn is a list in the model, a comma string in some profiles
    if let Some(Value::String(s)) = obj.get("alpn") {
        let list: Vec<Value> = s
            .split(',')
            .map(str::trim)
            .filter(|x| !x.is_empty())
            .map(|x| Value::String(x.to_string()))
            .collect();
        obj.insert("alpn".into(), Value::Array(list));
    }
    // option objects mihomo writes as numbers in some profiles
    if let Some(g) = obj.get_mut("grpc-opts").and_then(Value::as_object_mut)
        && let Some(n) = g.get("grpc-service-name").and_then(Value::as_u64)
    {
        g.insert("grpc-service-name".into(), Value::String(n.to_string()));
    }
    if let Some(r) = obj.get_mut("reality-opts").and_then(Value::as_object_mut) {
        for key in ["short-id", "public-key"] {
            if let Some(n) = r.get(key).and_then(Value::as_u64) {
                r.insert(key.into(), Value::String(n.to_string()));
            }
        }
    }
    // mihomo keeps http-opts and h2-opts side by side and picks by `network`;
    // one serde field cannot carry both names (a duplicate-field error would
    // drop the whole node), so pick here before deserializing.
    if let Some(h2) = obj.remove("h2-opts") {
        let prefer_h2 = obj
            .get("network")
            .and_then(|n| n.as_str())
            .is_some_and(|n| n.eq_ignore_ascii_case("h2"));
        if prefer_h2 || !obj.contains_key("http-opts") {
            obj.insert("http-opts".into(), h2);
        }
    }
    // mihomo keeps the vhost of the http transport in headers.Host
    if let Some(opts) = obj.get_mut("http-opts").and_then(|o| o.as_object_mut())
        && !opts.contains_key("host")
        && let Some(h) = opts
            .get("headers")
            .and_then(|h| h.get("Host").or_else(|| h.get("host")))
            .and_then(first_str)
    {
        opts.insert("host".into(), Value::String(h.to_string()));
    }
    if let Some(Value::String(p)) = obj.get("port")
        && let Ok(n) = p.trim().parse::<u16>()
    {
        obj.insert("port".into(), Value::Number(n.into()));
    }
    for key in ["tls", "skip-cert-verify"] {
        let norm = match obj.get(key) {
            Some(Value::String(s)) if s.eq_ignore_ascii_case("true") => Some(true),
            Some(Value::String(s)) if s.eq_ignore_ascii_case("false") => Some(false),
            Some(Value::Number(n)) if n.as_u64() == Some(1) => Some(true),
            Some(Value::Number(n)) if n.as_u64() == Some(0) => Some(false),
            _ => None,
        };
        if let Some(b) = norm {
            obj.insert(key.into(), Value::Bool(b));
        }
    }
    v
}

/// The first string of a scalar or list value (mihomo writes lists for paths,
/// hosts and headers).
fn first_str(v: &Value) -> Option<&str> {
    match v {
        Value::String(s) => Some(s),
        Value::Array(a) => a.first().and_then(Value::as_str),
        _ => None,
    }
}

/// mihomo's `http` transport is HTTP/1.1 masking, not h2: rename it so the
/// model (and the Xray probe, which only speaks HTTP/2) cannot confuse them.
/// Only Clash profiles are unambiguous - a Sub-Store JSON may be our own
/// artifact, where `http` is Xray's name for h2.
fn clash_transport_semantics(mut v: Value) -> Value {
    if let Some(obj) = v.as_object_mut()
        && obj
            .get("network")
            .and_then(|n| n.as_str())
            .is_some_and(|n| n.eq_ignore_ascii_case("http"))
    {
        obj.insert("network".into(), Value::String("http1".into()));
    }
    v
}

fn parse_clash_yaml(body: &str) -> Option<Vec<Proxy>> {
    // Gate before a full YAML parse: a link list is also valid YAML (a plain
    // scalar), and most sources are link lists.
    if !looks_like_clash(body) || has_alias(body) {
        return None;
    }
    let mut list = Vec::new();
    let mut parsed = false;
    let mut failures = 0u8;
    // One document per iteration: a trailing `---` or a second document must
    // not throw away the profile in the first one. After a YAML error the
    // iterator yields the failed document forever, so two failures in a row
    // (one bad document ahead of a good one is tolerated) end the loop.
    for doc in yaml_serde::Deserializer::from_str(body) {
        match <ClashDoc as serde::Deserialize>::deserialize(doc) {
            Ok(doc) => {
                failures = 0;
                parsed = true;
                // One malformed proxy must not throw away the rest.
                list.extend(doc.proxies.into_iter().filter_map(|v| {
                    serde_json::from_value(clash_transport_semantics(normalize_proxy(v))).ok()
                }));
            }
            Err(_) => {
                failures += 1;
                if failures >= 2 {
                    break;
                }
            }
        }
    }
    parsed.then_some(list)
}

/// A JSON proxy list: a bare array of proxy objects (Sub-Store schema, e.g.
/// one of our own artifacts) or an object with a `proxies` array (a Clash
/// profile exported as JSON). Entries that do not deserialize are skipped.
fn parse_proxy_json(body: &str) -> Option<Vec<Proxy>> {
    let t = body.trim_start();
    // An object with `proxies` is a Clash profile exported as JSON (mihomo
    // semantics); a bare array is the Sub-Store schema, e.g. our artifact,
    // where `http` is Xray's name for h2.
    let (items, clash): (Vec<Value>, bool) = if t.starts_with('[') {
        (serde_json::from_str(t).ok()?, false)
    } else if t.starts_with('{') {
        let v: Value = serde_json::from_str(t).ok()?;
        (v.get("proxies")?.as_array()?.clone(), true)
    } else {
        return None;
    };
    Some(
        items
            .into_iter()
            .filter_map(|v| {
                let v = normalize_proxy(v);
                let v = if clash {
                    clash_transport_semantics(v)
                } else {
                    v
                };
                serde_json::from_value(v).ok()
            })
            .collect(),
    )
}

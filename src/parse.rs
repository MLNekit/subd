//! Share-link parsing: base64 / plain link lists -> normalized proxies.
//!
//! Supported schemes: vless, vmess, trojan, ss, hysteria2 (hy2), tuic, anytls.
//! Everything else (socks/http/https/ssr/hysteria v1, ...) is dropped.

use crate::model::{GrpcOpts, Proxy, RealityOpts, WsOpts, XhttpOpts};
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

fn percent_decode(s: &str) -> String {
    let bytes = s.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%'
            && i + 2 < bytes.len()
            && let Ok(hex) = std::str::from_utf8(&bytes[i + 1..i + 3])
            && let Ok(v) = u8::from_str_radix(hex, 16)
        {
            out.push(v);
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
    let (host, port) = if let Some((h, p)) = hostport.rsplit_once(':') {
        (h.to_string(), p.parse::<u16>().ok()?)
    } else {
        (hostport.to_string(), 443)
    };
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
        _ => {}
    }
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
        proxy.fingerprint = p.q("fp").map(str::to_string);
    }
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
                skip_cert_verify: p.q("allowInsecure") == Some("1") || p.q("insecure") == Some("1"),
                reality: None,
                ws: None,
                grpc: None,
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
                proxy.fingerprint = p.q("fp").map(str::to_string);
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
            let (userinfo, hostport) = if let Some(at) = head.rfind('@') {
                (head[..at].to_string(), head[at + 1..].to_string())
            } else {
                let raw = b64_decode(head.split('/').next().unwrap_or(head))?;
                let decoded = String::from_utf8_lossy(&raw).into_owned();
                let (u, h) = decoded.rsplit_once('@')?;
                (u.to_string(), h.to_string())
            };
            let creds = String::from_utf8_lossy(&b64_decode(&userinfo)?).into_owned();
            let (method, password) = creds.split_once(':')?;
            let (host, port) = hostport.rsplit_once(':')?;
            Some(Proxy {
                kind: "ss".into(),
                server: host.to_string(),
                port: port.parse().ok()?,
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
                skip_cert_verify: p.q("insecure") == Some("1"),
                reality: None,
                ws: None,
                grpc: None,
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
                skip_cert_verify: p.q("insecure") == Some("1")
                    || p.q("allow_insecure") == Some("1"),
                reality: None,
                ws: None,
                grpc: None,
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

/// Parse a whole source body (plain or base64 link list).
pub fn parse_source(text: &str) -> Vec<Proxy> {
    let trimmed = text.trim();
    let head: String = trimmed.chars().take(2000).collect();
    let body = if head.contains("://") {
        trimmed.to_string()
    } else {
        match b64_decode(trimmed) {
            Some(raw) => String::from_utf8_lossy(&raw).into_owned(),
            None => trimmed.to_string(),
        }
    };
    body.lines().filter_map(|l| parse_link(l.trim())).collect()
}

//! Minimal HTTP server: serves the published artifact by name in several
//! client formats.
//!
//! Routes:
//!   GET /health                     -> "ok"
//!   GET /share/<name>               -> artifact in the format matching the UA
//!   GET /share/col/<name>           -> same
//!   GET /share/sub/<name>           -> same
//!
//! `<name>` must be one of the configured collections ([`ServerCfg::allowed`]):
//! nothing else in the data directory (registry, pool, report, ...) is ever
//! reachable over HTTP.
//!
//! Format: `?target=json|b64|clash|singbox` wins; otherwise sniffed from the
//! User-Agent (clash/mihomo -> clash, sing-box -> singbox, Exclave -> json,
//! everything else -> b64 links).
//!
//! If `token_file` is configured, `?token=...` must match its content.

use crate::format;
use crate::model::Proxy;
use std::collections::{BTreeMap, HashMap};
use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, RwLock};
use std::time::{Duration, Instant};

/// Concurrent HTTP connections beyond this are answered with 503 and closed.
pub(crate) const MAX_CONNECTIONS: usize = 64;
/// Read/write timeout for one socket: an idle client cannot pin a thread.
const IO_TIMEOUT: Duration = Duration::from_secs(10);
/// How long a poll of a non-blocking listener waits before checking `stop`.
const ACCEPT_POLL: Duration = Duration::from_millis(25);

/// Rendered artifact bodies by ETag: the tag covers the artifact content, the
/// negotiated format and the formatter version, so a hit is always the exact
/// representation the client would have received.
pub type RenderCache = Arc<Mutex<HashMap<String, Arc<String>>>>;

/// Entries kept before the cache is dropped: only the current artifacts are
/// ever revalidated, and every sweep would otherwise add one per format.
const CACHE_MAX: usize = 16;
/// Byte budget too: 16 entries of pretty sing-box JSON could be tens of MB on
/// a router.
const CACHE_MAX_BYTES: usize = 8 * 1024 * 1024;

#[derive(Clone)]
pub struct ServerCfg {
    pub listen: String,
    pub data_dir: String,
    pub token: Option<String>,
    pub formats: BTreeMap<String, Vec<String>>,
    /// Artifact names (collection names) that may be served. Shared so a
    /// long-running `run` can reload it when the config changes.
    pub allowed: Arc<RwLock<Vec<String>>>,
    /// Parsed and rendered bodies, shared by all connections.
    pub cache: RenderCache,
}

/// Render `tag` once: a hit is returned as is, a miss is built and stored. A
/// build failure (a corrupt artifact) is not cached.
fn cached(
    cache: &RenderCache,
    tag: &str,
    build: impl FnOnce() -> Option<String>,
) -> Option<Arc<String>> {
    if let Some(hit) = cache.lock().unwrap_or_else(|e| e.into_inner()).get(tag) {
        return Some(Arc::clone(hit));
    }
    let body = Arc::new(build()?);
    let mut c = cache.lock().unwrap_or_else(|e| e.into_inner());
    let bytes: usize = c.values().map(|b| b.len()).sum();
    if c.len() >= CACHE_MAX || bytes.saturating_add(body.len()) > CACHE_MAX_BYTES {
        // the old representations are stale anyway (clients revalidate)
        c.clear();
    }
    c.insert(tag.to_string(), Arc::clone(&body));
    Some(body)
}

/// Bind the listen address, returning the error instead of panicking.
pub fn bind(listen: &str) -> std::io::Result<TcpListener> {
    TcpListener::bind(listen)
}

/// Bind and serve forever (CLI `serve`).
pub fn serve(cfg: ServerCfg) {
    let listener =
        bind(&cfg.listen).unwrap_or_else(|e| panic!("cannot listen on {}: {e}", cfg.listen));
    serve_on(listener, cfg);
}

/// Serve forever on an already bound listener.
pub fn serve_on(listener: TcpListener, cfg: ServerCfg) {
    let never = AtomicBool::new(false);
    serve_until(listener, cfg, &never);
}

/// Serve until `stop` is set. The listener is polled, so shutdown needs no
/// connection from outside.
pub fn serve_until(listener: TcpListener, cfg: ServerCfg, stop: &AtomicBool) {
    // the actual address: `listen` may use port 0
    let addr = listener
        .local_addr()
        .map(|a| a.to_string())
        .unwrap_or_else(|_| cfg.listen.clone());
    crate::logging::info(&format!("listening on {addr}"));
    let _ = listener.set_nonblocking(true);
    let cfg = Arc::new(cfg);
    let live = Arc::new(AtomicUsize::new(0));
    while !stop.load(Ordering::SeqCst) {
        match listener.accept() {
            Ok((stream, _addr)) => {
                let Some(slot) = take_slot(&live) else {
                    reject(stream);
                    continue;
                };
                let cfg = Arc::clone(&cfg);
                std::thread::spawn(move || {
                    let _slot = slot;
                    handle(stream, &cfg);
                });
            }
            Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                std::thread::sleep(ACCEPT_POLL);
            }
            Err(_) => std::thread::sleep(ACCEPT_POLL),
        }
    }
}

/// Take a connection slot if one is free; dropping the returned guard frees it.
pub(crate) fn take_slot(live: &Arc<AtomicUsize>) -> Option<ConnSlot> {
    if acquire(live) {
        Some(ConnSlot(Arc::clone(live)))
    } else {
        None
    }
}

fn acquire(live: &AtomicUsize) -> bool {
    let mut n = live.load(Ordering::SeqCst);
    loop {
        if n >= MAX_CONNECTIONS {
            return false;
        }
        match live.compare_exchange(n, n + 1, Ordering::SeqCst, Ordering::SeqCst) {
            Ok(_) => return true,
            Err(actual) => n = actual,
        }
    }
}

pub(crate) struct ConnSlot(Arc<AtomicUsize>);

impl Drop for ConnSlot {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::SeqCst);
    }
}

fn reject(mut stream: TcpStream) {
    let _ = stream.set_write_timeout(Some(Duration::from_secs(1)));
    let _ = stream.write_all(
        b"HTTP/1.1 503 Service Unavailable\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
    );
}

/// Request text is untrusted: strip control characters before logging.
fn log_safe(s: &str) -> String {
    s.chars()
        .map(|c| if c.is_control() { '?' } else { c })
        .collect()
}

/// Write the whole slice, but never past `deadline`: the per-write socket
/// timeout alone is reset by every partial send, so a client reading a few
/// bytes at a time could hold the connection (and its slot) forever.
pub(crate) fn write_bounded(stream: &mut TcpStream, bytes: &[u8], deadline: Instant) -> bool {
    let mut sent = 0;
    while sent < bytes.len() {
        let left = deadline.saturating_duration_since(Instant::now());
        if left.is_zero() {
            return false;
        }
        let _ = stream.set_write_timeout(Some(left));
        match stream.write(&bytes[sent..]) {
            Ok(0) => return false,
            Ok(k) => sent += k,
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => {}
            Err(_) => return false,
        }
    }
    true
}

/// One request on one connection.
struct Req<'a> {
    stream: &'a mut TcpStream,
    head_only: bool,
    method: &'a str,
    path: &'a str,
    /// Absolute end of the whole request/response exchange.
    deadline: Instant,
}

impl Req<'_> {
    fn respond(&mut self, status: &str, ctype: &str, body: &str) {
        self.respond_extra(status, ctype, &[], body);
    }

    fn respond_extra(&mut self, status: &str, ctype: &str, extra: &[(&str, &str)], body: &str) {
        // Access log at debug level: path only, the query may carry the token.
        crate::logging::debug(&format!(
            "http {} {} -> {status}",
            log_safe(self.method),
            log_safe(self.path)
        ));
        let mut head = format!(
            "HTTP/1.1 {status}\r\nContent-Type: {ctype}\r\nContent-Length: {}\r\n",
            body.len()
        );
        for (k, v) in extra {
            head.push_str(&format!("{k}: {v}\r\n"));
        }
        head.push_str("Connection: close\r\n\r\n");
        if !write_bounded(self.stream, head.as_bytes(), self.deadline) {
            return;
        }
        if !self.head_only {
            write_bounded(self.stream, body.as_bytes(), self.deadline);
        }
    }

    fn not_modified(&mut self, tag: &str) {
        crate::logging::debug(&format!(
            "http {} {} -> 304",
            log_safe(self.method),
            log_safe(self.path)
        ));
        let head = format!(
            "HTTP/1.1 304 Not Modified\r\nETag: {tag}\r\nCache-Control: private, no-cache\r\nVary: User-Agent\r\nConnection: close\r\n\r\n"
        );
        write_bounded(self.stream, head.as_bytes(), self.deadline);
    }
}

/// All values of a request header joined with ", " (RFC 9110 allows repeating
/// a field as a comma-separated list), matched case-insensitively.
fn header(req: &str, name: &str) -> Option<String> {
    let values: Vec<&str> = req
        .lines()
        .filter_map(|l| {
            let (k, v) = l.split_once(':')?;
            if k.trim().eq_ignore_ascii_case(name) {
                Some(v.trim())
            } else {
                None
            }
        })
        .collect();
    (!values.is_empty()).then(|| values.join(", "))
}

/// Strong ETag from the artifact bytes: length + FNV-1a. Cheap and stable
/// enough for client revalidation (the artifact is a few hundred KB at most).
fn etag(data: &[u8]) -> String {
    let mut h: u64 = 0xcbf2_9ce4_8422_2325;
    for b in data {
        h ^= u64::from(*b);
        h = h.wrapping_mul(0x100_0000_01b3);
    }
    format!("\"{:x}-{:x}\"", data.len(), h)
}

pub(crate) fn pick_format(
    ua: &str,
    query: &str,
    formats: &BTreeMap<String, Vec<String>>,
) -> String {
    if let Some(t) = query.split('&').find_map(|kv| kv.strip_prefix("target=")) {
        let t = match t.to_ascii_lowercase().as_str() {
            "yaml" | "meta" | "mihomo" | "clash-meta" | "clashmeta" => "clash".to_string(),
            "sing-box" | "sing_box" => "singbox".to_string(),
            "v2ray" | "v2rayn" | "shadowrocket" => "b64".to_string(),
            other => other.to_string(),
        };
        // the server renders exactly these: `formats` only routes User-Agents,
        // so dropping a key there must not break an explicit target
        return if ["json", "b64", "clash", "singbox"].contains(&t.as_str()) {
            t
        } else {
            "b64".into()
        };
    }
    let ua = ua.to_ascii_lowercase();
    for (fmt, keys) in formats {
        // only these render: a typo'd key must not route a client to the
        // b64 fallback (the next matching key may still be a real one)
        if !["json", "b64", "clash", "singbox"].contains(&fmt.as_str()) {
            continue;
        }
        if keys.iter().any(|k| ua.contains(&k.to_ascii_lowercase())) {
            return fmt.clone();
        }
    }
    "b64".into()
}

/// Constant-time string equality (length differences are folded into the
/// result instead of short-circuiting).
pub(crate) fn token_eq(a: &str, b: &str) -> bool {
    let (a, b) = (a.as_bytes(), b.as_bytes());
    let mut diff = a.len() ^ b.len();
    let n = a.len().max(b.len());
    for i in 0..n {
        let x = a.get(i).copied().unwrap_or(0);
        let y = b.get(i).copied().unwrap_or(0);
        diff |= usize::from(x ^ y);
    }
    diff == 0
}

/// Is the request's `If-None-Match` satisfied by `tag`? RFC 9110: `*` matches
/// any existing representation, the value may be a comma-separated list and
/// weak validators (`W/"..."`) use the weak comparison.
fn if_none_match(value: &str, tag: &str) -> bool {
    value.split(',').any(|v| {
        let v = v.trim();
        let v = v.strip_prefix("W/").unwrap_or(v);
        v == "*" || v == tag
    })
}

/// HTML-escape untrusted text (collection names come from config).
fn html_escape(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for c in s.chars() {
        match c {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&#x27;"),
            _ => out.push(c),
        }
    }
    out
}

/// Human-friendly index for `GET /`. Collection names are listed only when the
/// client could fetch them anyway (`list_ok`); a token the client already sent
/// is echoed into the links so they work.
fn index_page(allowed: &[String], list_ok: bool, token: Option<&str>) -> String {
    let mut names: Vec<&String> = allowed.iter().filter(|n| is_safe_name(n)).collect();
    names.sort();
    names.dedup();
    let suffix = match token {
        Some(t) => format!("?token={}", html_escape(&percent_encode(t))),
        None => String::new(),
    };
    let mut body = String::from(
        "<!doctype html><html><head><meta charset=\"utf-8\"><title>subd</title></head><body>\
         <h1>subd</h1><p><a href=\"/health\">health</a> · <a href=\"/metrics\">metrics</a></p>",
    );
    if list_ok {
        body.push_str("<ul>");
        for n in names {
            // the text is escaped, the href is also percent-encoded: a name
            // with a space, '#' or non-ASCII must stay one path segment
            let text = html_escape(n);
            let href = html_escape(&percent_encode(n));
            body.push_str(&format!(
                "<li><a href=\"/share/col/{href}{suffix}\">{text}</a></li>"
            ));
        }
        body.push_str("</ul>");
    } else {
        body.push_str("<p>token required: append <code>?token=...</code></p>");
    }
    body.push_str("</body></html>");
    body
}

/// Percent-decode the `token=` query value: clients URL-encode tokens that
/// contain `+`, `&`, `%` or spaces.
fn query_token(query: &str) -> String {
    crate::parse::percent_decode(
        query
            .split('&')
            .find_map(|kv| kv.strip_prefix("token="))
            .unwrap_or(""),
    )
}

/// Percent-encode a value for a query string (unreserved characters stay).
fn percent_encode(s: &str) -> String {
    let mut out = String::new();
    for b in s.bytes() {
        match b {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~' => {
                out.push(b as char)
            }
            _ => out.push_str(&format!("%{b:02X}")),
        }
    }
    out
}

pub(crate) fn handle(mut stream: TcpStream, cfg: &ServerCfg) {
    let _ = stream.set_nonblocking(false);
    let _ = stream.set_read_timeout(Some(IO_TIMEOUT));
    let _ = stream.set_write_timeout(Some(IO_TIMEOUT));
    let mut buf = [0u8; 16384];
    let mut n = 0usize;
    // Read until the headers are complete, the buffer is full, or the whole
    // request has taken IO_TIMEOUT: one read() is not enough, a client or a
    // proxy may split the request over several TCP segments.
    let deadline = Instant::now() + IO_TIMEOUT;
    loop {
        if n == buf.len() {
            break;
        }
        let left = deadline.saturating_duration_since(Instant::now());
        if left.is_zero() {
            break;
        }
        let _ = stream.set_read_timeout(Some(left));
        match stream.read(&mut buf[n..]) {
            Ok(0) => break,
            Ok(k) => {
                n += k;
                // a bare LF is a valid line ending too (RFC 9112)
                if buf[..n].windows(4).any(|w| w == b"\r\n\r\n")
                    || buf[..n].windows(2).any(|w| w == b"\n\n")
                {
                    break;
                }
            }
            Err(_) => break,
        }
    }
    let req = String::from_utf8_lossy(&buf[..n]);
    let line = req.lines().next().unwrap_or("");
    let mut parts = line.split_whitespace();
    let method = parts.next().unwrap_or("");
    let mut target = parts.next().unwrap_or("/");
    // absolute-form (RFC 9112: an origin server must accept it, e.g. a client
    // configured with us as its proxy): keep only the path and query.
    // An origin-form target always starts with '/', so a `://` inside its
    // query (a URL passed as a parameter) is not an authority.
    let owned;
    if !target.starts_with('/')
        && let Some(rest) = target.split_once("://").map(|(_, r)| r)
    {
        let cut = rest.find(['/', '?']).unwrap_or(rest.len());
        owned = if rest.as_bytes().get(cut) == Some(&b'/') {
            rest[cut..].to_string()
        } else {
            format!("/{}", &rest[cut..])
        };
        target = &owned;
    }
    let (path, query) = match target.split_once('?') {
        Some((p, q)) => (p, q),
        None => (target, ""),
    };
    // clients URL-encode the collection name: decode first and validate the
    // decoded form (an encoded separator must not slip through)
    let path = crate::parse::percent_decode(path);
    let path = path.as_str();
    let mut r = Req {
        stream: &mut stream,
        head_only: method == "HEAD",
        method,
        path,
        deadline: Instant::now() + IO_TIMEOUT,
    };
    if method != "GET" && method != "HEAD" {
        return r.respond_extra(
            "405 Method Not Allowed",
            "text/plain",
            &[("Allow", "GET, HEAD")],
            "method",
        );
    }
    if path == "/health" {
        return r.respond("200 OK", "text/plain", "ok");
    }
    if path == "/" {
        let list_ok = match &cfg.token {
            None => true,
            Some(expected) => !expected.is_empty() && token_eq(&query_token(query), expected),
        };
        // snapshot the list: a guard held across the blocking response write
        // would stall the scheduler's write() for the whole write timeout
        let names = cfg
            .allowed
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .clone();
        // only echo a token the client already proved it knows
        let token = cfg.token.as_deref().filter(|_| list_ok);
        // like the artifacts: the page can echo a bearer token in its links
        return r.respond_extra(
            "200 OK",
            "text/html; charset=utf-8",
            &[
                ("Cache-Control", "private, no-cache"),
                ("Vary", "User-Agent"),
            ],
            &index_page(&names, list_ok, token),
        );
    }
    if path == "/metrics" {
        let body = crate::metrics::render(std::path::Path::new(&cfg.data_dir));
        return r.respond("200 OK", "text/plain; version=0.0.4", &body);
    }
    let rest = path
        .strip_prefix("/share/col/")
        .or_else(|| path.strip_prefix("/share/sub/"))
        .or_else(|| path.strip_prefix("/share/"));
    let name = match rest {
        Some(n) if is_safe_name(n) && is_allowed(cfg, n) => n,
        _ => return r.respond("404 Not Found", "text/plain", "not found"),
    };
    if let Some(expected) = &cfg.token {
        if expected.is_empty() {
            // A configured but empty token would authenticate everyone.
            return r.respond(
                "503 Service Unavailable",
                "text/plain",
                "token misconfigured",
            );
        }
        let token = query_token(query);
        if !token_eq(&token, expected) {
            return r.respond("404 Not Found", "text/plain", "not found");
        }
    }
    let file = format!("{}/{}.json", cfg.data_dir.trim_end_matches('/'), name);
    let Ok(raw) = std::fs::read_to_string(&file) else {
        return r.respond("404 Not Found", "text/plain", "not found");
    };
    let ua = header(&req, "user-agent").unwrap_or_default();
    let fmt = pick_format(&ua, query, &cfg.formats);
    // The validator must identify the representation, not just the file: the
    // body also depends on the negotiated format and on the formatter version.
    let tag = etag(format!("{}\n{fmt}\n{raw}", env!("CARGO_PKG_VERSION")).as_bytes());
    let extra = [
        ("ETag", tag.as_str()),
        ("Cache-Control", "private, no-cache"),
        ("Vary", "User-Agent"),
    ];
    if header(&req, "if-none-match").is_some_and(|v| if_none_match(&v, &tag)) {
        return r.not_modified(&tag);
    }
    if fmt == "json" {
        return r.respond_extra("200 OK", "application/json", &extra, &raw);
    }
    // the tag identifies this representation of this file, so file + tag is
    // the cache key (a hash collision must not mix two collections): the
    // artifact is parsed and rendered once, not per request
    let key = format!("{file}\n{tag}");
    let body = match cached(&cfg.cache, &key, || {
        let proxies: Vec<Proxy> = serde_json::from_str(&raw).ok()?;
        Some(match fmt.as_str() {
            "clash" => format::to_clash(&proxies),
            "singbox" => format::to_singbox(&proxies),
            _ => format::to_b64(&proxies),
        })
    }) {
        Some(body) => body,
        None => return r.respond("500 Internal Server Error", "text/plain", "artifact"),
    };
    let content_type = match fmt.as_str() {
        "clash" => "text/yaml; charset=utf-8",
        "singbox" => "application/json",
        _ => "text/plain; charset=utf-8",
    };
    r.respond_extra("200 OK", content_type, &extra, &body)
}

/// Is `name` one of the configured collections right now?
fn is_allowed(cfg: &ServerCfg, name: &str) -> bool {
    cfg.allowed
        .read()
        .unwrap_or_else(|e| e.into_inner())
        .iter()
        .any(|a| a == name)
}

/// A single artifact name: no separators, no parent traversal, not empty, and
/// never one of the private data files (registry, pool, report, sources) -
/// compared case-insensitively because the filesystem may be.
pub(crate) fn is_safe_name(n: &str) -> bool {
    !n.is_empty()
        // a control character (NUL!) truncates the path in Win32 APIs
        && !n.chars().any(char::is_control)
        && !n.contains('/')
        && !n.contains('\\')
        && !n.contains(':')
        && !n.contains("..")
        && !n.ends_with('.')
        && !n.ends_with(' ')
        && !crate::config::is_reserved_data_name(n)
        // CON, NUL, ... resolve to a device in every directory
        && !crate::config::is_windows_device(n)
}

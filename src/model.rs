//! Normalized proxy model - a subset of the Sub-Store JSON schema, shaped so
//! that an Xray outbound can be generated from it.

use serde::{Deserialize, Serialize};
use serde_json::Value;

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Proxy {
    #[serde(rename = "type")]
    pub kind: String,
    pub server: String,
    pub port: u16,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub uuid: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub password: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cipher: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub network: Option<String>,
    #[serde(default)]
    pub tls: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sni: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub alpn: Vec<String>,
    #[serde(
        rename = "client-fingerprint",
        default,
        skip_serializing_if = "Option::is_none"
    )]
    pub fingerprint: Option<String>,
    #[serde(rename = "skip-cert-verify", default)]
    pub skip_cert_verify: bool,
    #[serde(
        rename = "reality-opts",
        default,
        skip_serializing_if = "Option::is_none"
    )]
    pub reality: Option<RealityOpts>,
    #[serde(rename = "ws-opts", default, skip_serializing_if = "Option::is_none")]
    pub ws: Option<WsOpts>,
    #[serde(rename = "grpc-opts", default, skip_serializing_if = "Option::is_none")]
    pub grpc: Option<GrpcOpts>,
    #[serde(rename = "http-opts", default, skip_serializing_if = "Option::is_none")]
    pub http: Option<HttpOpts>,
    #[serde(
        rename = "xhttp-opts",
        default,
        skip_serializing_if = "Option::is_none"
    )]
    pub xhttp: Option<XhttpOpts>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub flow: Option<String>,
    #[serde(rename = "alterId", default, skip_serializing_if = "Option::is_none")]
    pub alter_id: Option<u32>,
    /// Origin source name (internal, ignored by clients).
    #[serde(rename = "_source", default, skip_serializing_if = "Option::is_none")]
    pub source: Option<String>,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct RealityOpts {
    #[serde(rename = "public-key", default)]
    pub public_key: String,
    #[serde(rename = "short-id", default)]
    pub short_id: String,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct WsOpts {
    #[serde(default = "default_path")]
    pub path: String,
    #[serde(default)]
    pub headers: serde_json::Map<String, Value>,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct GrpcOpts {
    #[serde(rename = "grpc-service-name", default)]
    pub service_name: String,
}

/// h2 / HTTP transport options (Xray calls it "http", mihomo "h2").
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct HttpOpts {
    #[serde(default = "default_path", deserialize_with = "de_path")]
    pub path: String,
    #[serde(
        default,
        deserialize_with = "de_first_string",
        skip_serializing_if = "String::is_empty"
    )]
    pub host: String,
    /// mihomo's HTTP/1.1 masking only (its default is GET when empty).
    #[serde(
        default,
        deserialize_with = "de_first_string",
        skip_serializing_if = "String::is_empty"
    )]
    pub method: String,
    /// Raw mihomo `http-opts.headers` (a map of string lists), kept verbatim
    /// so a Clash round trip is faithful.
    #[serde(
        default,
        deserialize_with = "de_headers",
        skip_serializing_if = "serde_json::Map::is_empty"
    )]
    pub headers: serde_json::Map<String, Value>,
}

impl Default for HttpOpts {
    fn default() -> Self {
        // an absent path means "/" to every client, not ""
        Self {
            path: default_path(),
            host: String::new(),
            method: String::new(),
            headers: serde_json::Map::new(),
        }
    }
}

/// Clash writes `http-opts.path` and `h2-opts.host` as lists; the model keeps
/// the first value (Xray and sing-box need a single path/host). A null or an
/// unexpected shape is not an error: dropping the whole proxy over it would
/// lose the node.
fn de_first_string<'de, D: serde::Deserializer<'de>>(d: D) -> Result<String, D::Error> {
    #[derive(Deserialize)]
    #[serde(untagged)]
    enum OneOrMany {
        One(String),
        Many(Vec<String>),
        Other(Value),
    }
    Ok(match OneOrMany::deserialize(d)? {
        OneOrMany::One(s) => s,
        OneOrMany::Many(v) => v.into_iter().next().unwrap_or_default(),
        OneOrMany::Other(v) => v.as_str().unwrap_or_default().to_string(),
    })
}

/// [`de_first_string`] for `path`: a missing/empty value is the client
/// default "/".
fn de_path<'de, D: serde::Deserializer<'de>>(d: D) -> Result<String, D::Error> {
    Ok(match de_first_string(d)? {
        s if s.is_empty() => default_path(),
        s => s,
    })
}

/// `http-opts.headers`: the raw map, or empty for null / anything that is not
/// an object (a bad value must not drop the proxy).
fn de_headers<'de, D: serde::Deserializer<'de>>(
    d: D,
) -> Result<serde_json::Map<String, Value>, D::Error> {
    Ok(match Value::deserialize(d)? {
        Value::Object(m) => m,
        _ => serde_json::Map::new(),
    })
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct XhttpOpts {
    #[serde(default = "default_path")]
    pub path: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub host: Option<String>,
    #[serde(default = "default_mode")]
    pub mode: String,
    /// Raw Xray `extra` object, passed through unchanged.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub extra: Option<Value>,
}

fn default_path() -> String {
    "/".into()
}

fn default_mode() -> String {
    "auto".into()
}

impl Proxy {
    /// Stable identity used for dedup and the registry: the protocol plus the
    /// credentials that define it (`vless:uuid@h:443`, `ss:cipher:pw@h:443`,
    /// `tuic:uuid:pw@h:443`). Metadata a source may omit (transport, TLS,
    /// SNI, ...) is merged instead, so it is not part of the identity.
    pub fn ident(&self) -> String {
        let u = self.uuid.as_deref().unwrap_or("");
        let p = self.password.as_deref().unwrap_or("");
        let cred = match self.kind.as_str() {
            // these need more than one credential field
            "ss" => format!("{}:{p}", self.cipher.as_deref().unwrap_or("")),
            "tuic" => format!("{u}:{p}"),
            _ if !u.is_empty() => u.to_string(),
            _ => p.to_string(),
        };
        format!("{}:{cred}@{}:{}", self.kind, self.server, self.port)
    }

    /// TLS-based transport? (plaintext proxies are rejected by the pool policy)
    pub fn is_secure(&self) -> bool {
        // Reality verifies the server with its own key, not a certificate, so
        // a skip-verify flag next to it does not weaken anything - but only a
        // real key does that: an empty reality object authenticates nothing
        // and must not exempt the node from the policy.
        let reality = self
            .reality
            .as_ref()
            .is_some_and(|r| !r.public_key.is_empty());
        if self.skip_cert_verify && !reality {
            return false;
        }
        match self.kind.as_str() {
            "hysteria2" | "tuic" | "anytls" => true,
            _ => self.tls || reality,
        }
    }

    /// UDP-based protocols cannot be TCP-prechecked.
    pub fn is_udp(&self) -> bool {
        matches!(self.kind.as_str(), "hysteria2" | "tuic")
    }
}

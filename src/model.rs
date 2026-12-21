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
    /// Stable identity used for dedup and the registry: `uuid@server:port`.
    pub fn ident(&self) -> String {
        let secret = self
            .uuid
            .as_deref()
            .or(self.password.as_deref())
            .unwrap_or("");
        format!("{}@{}:{}", secret, self.server, self.port)
    }

    /// TLS-based transport? (plaintext proxies are rejected by the pool policy)
    pub fn is_secure(&self) -> bool {
        if self.skip_cert_verify {
            return false;
        }
        match self.kind.as_str() {
            "hysteria2" | "tuic" | "anytls" => true,
            _ => self.tls || self.reality.is_some(),
        }
    }

    /// UDP-based protocols cannot be TCP-prechecked.
    pub fn is_udp(&self) -> bool {
        matches!(self.kind.as_str(), "hysteria2" | "tuic")
    }
}

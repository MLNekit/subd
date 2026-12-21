//! Persistent node registry: every node ever seen, with test history.
//!
//! File layout stays compatible with the old checker: a flat JSON map of
//! ident -> entry plus a special "_geo" key with the IP -> country cache.
//! The file contains credentials: written with mode 600 on unix.

use crate::model::Proxy;
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};
use std::collections::BTreeMap;
use std::path::Path;

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct Entry {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub proxy: Option<Proxy>,
    #[serde(default)]
    pub first: String,
    #[serde(default)]
    pub last_seen: String,
    #[serde(default)]
    pub last_test: String,
    #[serde(default)]
    pub wins: u32,
    #[serde(default)]
    pub fails: u32,
    #[serde(default)]
    pub services: Vec<String>,
    #[serde(default)]
    pub latency: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub routing: Option<Value>,
}

#[derive(Default)]
pub struct Registry {
    pub entries: BTreeMap<String, Entry>,
    pub geo: BTreeMap<String, String>,
}

impl Registry {
    pub fn load(path: &Path) -> Self {
        let mut reg = Registry::default();
        let Ok(raw) = std::fs::read_to_string(path) else {
            return reg;
        };
        let Ok(map) = serde_json::from_str::<Map<String, Value>>(&raw) else {
            return reg;
        };
        for (k, v) in map {
            if k == "_geo" {
                reg.geo = serde_json::from_value(v).unwrap_or_default();
            } else if let Ok(e) = serde_json::from_value::<Entry>(v) {
                reg.entries.insert(k, e);
            }
        }
        reg
    }

    pub fn save(&self, path: &Path) {
        let mut map = Map::new();
        for (k, v) in &self.entries {
            if let Ok(v) = serde_json::to_value(v) {
                map.insert(k.clone(), v);
            }
        }
        if let Ok(v) = serde_json::to_value(&self.geo) {
            map.insert("_geo".into(), v);
        }
        let tmp = path.with_extension("tmp");
        if std::fs::write(&tmp, serde_json::to_string(&Value::Object(map)).unwrap()).is_ok() {
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                let _ = std::fs::set_permissions(&tmp, std::fs::Permissions::from_mode(0o600));
            }
            let _ = std::fs::rename(&tmp, path);
        }
    }
}

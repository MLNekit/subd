//! Persistent node registry: every node ever seen, with test history.
//!
//! On-disk layout: a flat JSON map of ident -> entry plus reserved keys
//! `_schema` (format version) and `_geo` (IP -> country cache). Entries are
//! forward-compatible through serde defaults: a file written by an older
//! version loads unchanged, `_schema` marks the layout for migrations.
//! The file contains credentials: written atomically with mode 600 on unix.

use crate::model::Proxy;
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value, json};
use std::collections::BTreeMap;
use std::path::Path;

pub const SCHEMA_VERSION: u32 = 2;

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
    pub last_epoch: u64,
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
        let mut schema = 0u32;
        for (k, v) in map {
            match k.as_str() {
                "_schema" => schema = v.as_u64().unwrap_or(0) as u32,
                "_geo" => reg.geo = serde_json::from_value(v).unwrap_or_default(),
                _ => {
                    if let Ok(e) = serde_json::from_value::<Entry>(v) {
                        reg.entries.insert(k, e);
                    }
                }
            }
        }
        reg.migrate(schema);
        reg
    }

    /// Upgrade an older on-disk layout. Serde defaults already cover added
    /// entry fields; new layout-wide changes get their step here.
    fn migrate(&mut self, from: u32) {
        let _ = from; // v0/v1 -> v2: no layout-wide change needed yet
    }

    pub fn save(&self, path: &Path) {
        let mut map = Map::new();
        map.insert("_schema".into(), json!(SCHEMA_VERSION));
        for (k, v) in &self.entries {
            if let Ok(v) = serde_json::to_value(v) {
                map.insert(k.clone(), v);
            }
        }
        if let Ok(v) = serde_json::to_value(&self.geo) {
            map.insert("_geo".into(), v);
        }
        let body = serde_json::to_string(&Value::Object(map)).unwrap();
        let _ = crate::fsutil::write_atomic(path, body.as_bytes());
    }

    /// Drop entries that are dead beyond doubt or have not been tested for
    /// `keep_days`. Entries with an unknown test time (legacy) are kept.
    pub fn prune(&mut self, keep_days: u64, max_fails: u32, now_epoch: u64) -> usize {
        let cutoff = now_epoch.saturating_sub(keep_days * 86_400);
        let before = self.entries.len();
        self.entries.retain(|_, e| {
            if e.fails >= max_fails {
                return false;
            }
            e.last_epoch == 0 || e.last_epoch >= cutoff
        });
        before - self.entries.len()
    }
}

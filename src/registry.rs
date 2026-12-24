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

pub const SCHEMA_VERSION: u32 = 3;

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
    /// Original on-disk JSON per entry key: known fields are merged into it on
    /// save, so fields this version does not know are never dropped.
    original: BTreeMap<String, Value>,
    /// Entries that do not parse as `Entry` at all, kept verbatim.
    raw: BTreeMap<String, Value>,
    /// `_geo` as found on disk when it did not parse; written back untouched
    /// while the cache stays empty.
    geo_raw: Option<Value>,
    /// On-disk schema of the loaded file: a save never downgrades what a
    /// newer version wrote (it would then be migrated again as if it were old).
    schema: u32,
}

impl Registry {
    /// Load the registry.
    ///
    /// A missing file is an empty registry. An unreadable or corrupt file is
    /// an error: callers must not continue and overwrite it with an empty one.
    pub fn load(path: &Path) -> Result<Self, String> {
        let body = match std::fs::read_to_string(path) {
            Ok(raw) => raw,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(Registry::default()),
            Err(e) => return Err(format!("cannot read {}: {e}", path.display())),
        };
        let map = serde_json::from_str::<Map<String, Value>>(&body)
            .map_err(|e| format!("corrupt registry {}: {e}", path.display()))?;
        let mut reg = Registry::default();
        let mut schema = 0u32;
        for (k, v) in map {
            match k.as_str() {
                "_schema" => schema = v.as_u64().unwrap_or(0) as u32,
                "_geo" => match serde_json::from_value::<BTreeMap<String, String>>(v.clone()) {
                    Ok(g) => reg.geo = g,
                    Err(_) => reg.geo_raw = Some(v),
                },
                _ => match serde_json::from_value::<Entry>(v.clone()) {
                    Ok(e) => {
                        reg.entries.insert(k.clone(), e);
                        reg.original.insert(k, v);
                    }
                    Err(_) => {
                        reg.raw.insert(k, v);
                    }
                },
            }
        }
        reg.schema = schema;
        reg.migrate(schema);
        Ok(reg)
    }

    /// Upgrade an older on-disk layout. Serde defaults already cover added
    /// entry fields; new layout-wide changes get their step here.
    fn migrate(&mut self, from: u32) {
        if from >= 3 {
            return;
        }
        // v3: the identity includes the protocol and its credentials. Every
        // entry with a stored proxy is rekeyed. The raw JSON is moved with it
        // through a local map, so a key move can never clobber another entry's
        // raw fields.
        let mut originals = std::mem::take(&mut self.original);
        for (old, entry) in std::mem::take(&mut self.entries) {
            let Some(key) = entry.proxy.as_ref().map(|p| p.ident()) else {
                // nothing to recompute it from: kept under the old key (it can
                // no longer match the pool, but its history is not thrown away)
                self.entries.entry(old.clone()).or_insert(entry);
                // reattach its raw JSON under the same key, never over another
                if let Some(orig) = originals.remove(&old) {
                    self.original.entry(old).or_insert(orig);
                }
                continue;
            };
            let original = originals.remove(&old);
            match self.entries.entry(key.clone()) {
                std::collections::btree_map::Entry::Vacant(v) => {
                    v.insert(entry);
                    if let Some(o) = original {
                        self.original.insert(key, o);
                    }
                }
                // two old keys for one node: keep the better tested entry
                // (most evidence; a node that mostly failed is still history)
                std::collections::btree_map::Entry::Occupied(mut o) => {
                    if entry.wins + entry.fails > o.get().wins + o.get().fails {
                        o.insert(entry);
                        originals.remove(&key);
                        if let Some(orig) = original {
                            self.original.insert(key, orig);
                        }
                    }
                }
            }
        }
        // or_insert, not extend: an original must stay with its own entry
        for (k, v) in originals {
            self.original.entry(k).or_insert(v);
        }
    }

    /// Keys of entries this version could not parse (kept verbatim on save).
    /// The keys are registry idents and contain credentials too - a caller
    /// must redact them before showing them.
    pub fn unparsed_keys(&self) -> Vec<&str> {
        self.raw.keys().map(String::as_str).collect()
    }

    pub fn save(&self, path: &Path) -> Result<(), String> {
        // Keep the previous file: the registry is the only stateful data, and a
        // bad write must not be the end of it. `load` refuses to proceed on a
        // corrupt file, so the copy here is a registry this version accepted.
        if path.exists() {
            let bak = path.with_extension("json.bak");
            // atomic like the registry itself: a crash mid-copy must not
            // leave the spare copy truncated exactly when it is needed
            match std::fs::read(path)
                .map_err(|e| e.to_string())
                .and_then(|body| {
                    crate::fsutil::write_atomic(&bak, &body).map_err(|e| e.to_string())
                }) {
                Ok(()) => {}
                Err(e) => crate::logging::warn(&format!("cannot back up {}: {e}", path.display())),
            }
        }
        let mut map = Map::new();
        map.insert("_schema".into(), json!(self.schema.max(SCHEMA_VERSION)));
        for (k, v) in &self.raw {
            map.insert(k.clone(), v.clone());
        }
        for (k, e) in &self.entries {
            let Ok(mut val) = serde_json::to_value(e) else {
                continue;
            };
            // Merge the known fields into the entry as it was read, keeping
            // unknown fields written by another version.
            if let Some(orig) = self.original.get(k).and_then(Value::as_object) {
                let mut merged = orig.clone();
                if let Value::Object(known) = &val {
                    for (f, fv) in known {
                        merged.insert(f.clone(), fv.clone());
                    }
                }
                val = Value::Object(merged);
            }
            map.insert(k.clone(), val);
        }
        match (&self.geo_raw, self.geo.is_empty()) {
            (Some(raw), true) => {
                map.insert("_geo".into(), raw.clone());
            }
            _ => {
                if let Ok(v) = serde_json::to_value(&self.geo) {
                    map.insert("_geo".into(), v);
                }
            }
        }
        let body = serde_json::to_string(&Value::Object(map)).unwrap();
        crate::fsutil::write_atomic(path, body.as_bytes())
            .map_err(|e| format!("cannot write {}: {e}", path.display()))
    }

    /// Drop entries that are dead beyond doubt or have not been tested for
    /// `keep_days`. A 0 disables the rule for both (like the other 0
    /// settings: `0` must not mean "delete everything"), and entries with an
    /// unknown test time (legacy) are kept.
    pub fn prune(&mut self, keep_days: u64, max_fails: u32, now_epoch: u64) -> usize {
        let cutoff = now_epoch.saturating_sub(keep_days.saturating_mul(86_400));
        let before = self.entries.len();
        self.entries.retain(|_, e| {
            if max_fails > 0 && e.fails >= max_fails {
                return false;
            }
            keep_days == 0 || e.last_epoch == 0 || e.last_epoch >= cutoff
        });
        before - self.entries.len()
    }
}

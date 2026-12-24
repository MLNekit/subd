//! Prometheus text exposition built from the data directory.
//!
//! Reads only small sidecar files (`report.json`, `sources.json`), never the
//! registry, so a scrape is cheap even on a loaded box.

use serde_json::Value;
use std::fmt::Write as _;
use std::path::Path;

fn label(s: &str) -> String {
    s.replace('\\', "\\\\")
        .replace('"', "\\\"")
        .replace('\n', "\\n")
}

fn gauge(out: &mut String, name: &str, help: &str, labels: &str, value: f64) {
    if labels.is_empty() {
        let _ = writeln!(out, "# HELP {name} {help}");
        let _ = writeln!(out, "# TYPE {name} gauge");
        let _ = writeln!(out, "{name} {value}");
    } else {
        let _ = writeln!(out, "{name}{{{labels}}} {value}");
    }
}

pub fn render(data_dir: &Path) -> String {
    let mut out = String::new();

    let report: Value = std::fs::read_to_string(data_dir.join("report.json"))
        .ok()
        .and_then(|raw| serde_json::from_str(&raw).ok())
        .unwrap_or(Value::Null);
    if let Some(v) = report.get("pool").and_then(Value::as_f64) {
        gauge(
            &mut out,
            "subd_pool_nodes",
            "Unique nodes in the pool after dedup and TLS policy.",
            "",
            v,
        );
    }
    if let Some(v) = report.get("up").and_then(Value::as_f64) {
        gauge(
            &mut out,
            "subd_up_nodes",
            "Nodes that answered at least one service in the last sweep, before the per-collection filters and keep guards (the artifacts hold the published set).",
            "",
            v,
        );
    }
    // /health only says the process is up: this is the sweep outcome
    if let Some(ok) = report.get("ok").and_then(Value::as_bool) {
        gauge(
            &mut out,
            "subd_last_sweep_ok",
            "1 when every configured collection was published or already up to date in the last sweep.",
            "",
            f64::from(u8::from(ok)),
        );
    }
    if let Some(v) = report.get("duration_sec").and_then(Value::as_f64) {
        gauge(
            &mut out,
            "subd_sweep_duration_seconds",
            "Duration of the last sweep.",
            "",
            v,
        );
    }
    if let Some(v) = report.get("checked_at_epoch").and_then(Value::as_f64) {
        gauge(
            &mut out,
            "subd_last_sweep_timestamp_seconds",
            "Unix time of the last sweep.",
            "",
            v,
        );
    }
    if let Some(v) = report.get("registry").and_then(Value::as_f64) {
        gauge(
            &mut out,
            "subd_registry_entries",
            "Entries in the node registry after the last sweep.",
            "",
            v,
        );
    }
    if let Some(cols) = report.get("collections").and_then(Value::as_object) {
        let _ = writeln!(
            out,
            "# HELP subd_collection_candidates Nodes the last sweep considered publishable per collection (before the keep-previous guards)."
        );
        let _ = writeln!(out, "# TYPE subd_collection_candidates gauge");
        for (name, n) in cols {
            if let Some(n) = n.as_f64() {
                let _ = writeln!(
                    out,
                    "subd_collection_candidates{{collection=\"{}\"}} {}",
                    label(name),
                    n
                );
            }
        }
    }
    // per collection: which artifact was kept (and why) instead of republished
    if let Some(kept) = report.get("collections_kept").and_then(Value::as_object)
        && !kept.is_empty()
    {
        let _ = writeln!(
            out,
            "# HELP subd_collection_kept 1 when the last sweep kept the previous artifact of a collection."
        );
        let _ = writeln!(out, "# TYPE subd_collection_kept gauge");
        for (name, reason) in kept {
            // the report has the detail ("shrank 10 -> 2"); a label must stay
            // bounded, or every change is a new series and resets alert timers
            let reason = reason.as_str().unwrap_or("unknown");
            let reason = reason
                .split(' ')
                .next()
                .filter(|r| !r.is_empty())
                .unwrap_or("unknown");
            let _ = writeln!(
                out,
                "subd_collection_kept{{collection=\"{}\",reason=\"{}\"}} 1",
                label(name),
                label(reason)
            );
        }
    }
    if let Some(services) = report.get("services").and_then(Value::as_object) {
        let _ = writeln!(
            out,
            "# HELP subd_service_nodes Nodes that answered this service group in the last sweep (before collection filters and keep guards)."
        );
        let _ = writeln!(out, "# TYPE subd_service_nodes gauge");
        for (name, n) in services {
            if let Some(n) = n.as_f64() {
                let _ = writeln!(
                    out,
                    "subd_service_nodes{{service=\"{}\"}} {}",
                    label(name),
                    n
                );
            }
        }
    }

    let sources: Value = std::fs::read_to_string(data_dir.join("sources.json"))
        .ok()
        .and_then(|raw| serde_json::from_str(&raw).ok())
        .unwrap_or(Value::Null);
    if let Some(list) = sources.get("sources").and_then(Value::as_array) {
        let _ = writeln!(
            out,
            "# HELP subd_source_parsed_nodes Nodes parsed from a source in the last build."
        );
        let _ = writeln!(out, "# TYPE subd_source_parsed_nodes gauge");
        for s in list {
            let name = s.get("name").and_then(Value::as_str).unwrap_or("?");
            let parsed = s.get("parsed").and_then(Value::as_f64).unwrap_or(0.0);
            let _ = writeln!(
                out,
                "subd_source_parsed_nodes{{source=\"{}\"}} {}",
                label(name),
                parsed
            );
        }
        let _ = writeln!(
            out,
            "# HELP subd_source_failed 1 when the source could not be fetched in the last build."
        );
        let _ = writeln!(out, "# TYPE subd_source_failed gauge");
        for s in list {
            let name = s.get("name").and_then(Value::as_str).unwrap_or("?");
            let failed = s.get("failed").and_then(Value::as_bool).unwrap_or(false);
            let _ = writeln!(
                out,
                "subd_source_failed{{source=\"{}\"}} {}",
                label(name),
                u8::from(failed)
            );
        }
        let _ = writeln!(
            out,
            "# HELP subd_source_unique_nodes Unique nodes a source contributed after dedup in the last build."
        );
        let _ = writeln!(out, "# TYPE subd_source_unique_nodes gauge");
        for s in list {
            let name = s.get("name").and_then(Value::as_str).unwrap_or("?");
            let unique = s.get("unique").and_then(Value::as_f64).unwrap_or(0.0);
            let _ = writeln!(
                out,
                "subd_source_unique_nodes{{source=\"{}\"}} {}",
                label(name),
                unique
            );
        }
    }
    // pool_unique above is 0 when the previous pool was kept: this flag tells
    // "the pool is empty" from "the pool is stale"
    if let Some(kept) = sources.get("pool_kept").and_then(Value::as_bool) {
        gauge(
            &mut out,
            "subd_pool_kept",
            "1 when the last build kept the previous pool because nothing usable was fetched.",
            "",
            f64::from(u8::from(kept)),
        );
    }
    out
}

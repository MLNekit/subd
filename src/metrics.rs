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
            "Nodes published after the last sweep.",
            "",
            v,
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
    if let Some(services) = report.get("services").and_then(Value::as_object) {
        let _ = writeln!(
            out,
            "# HELP subd_service_nodes Published nodes where the service group works."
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
    }
    out
}

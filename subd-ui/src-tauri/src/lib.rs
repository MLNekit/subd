use serde_json::{json, Value};
use std::path::Path;
use std::process::{Child, Command, Stdio};
use std::sync::Mutex;

/// The engine process started from the UI (if any).
struct Engine(Mutex<Option<Child>>);

#[tauri::command]
fn status(data_dir: String, collection: String) -> Value {
    let data = Path::new(&data_dir);
    let read = |name: &str| -> Value {
        std::fs::read_to_string(data.join(name))
            .ok()
            .and_then(|raw| serde_json::from_str(&raw).ok())
            .unwrap_or(Value::Null)
    };
    let artifact = data.join(format!("{}.json", collection));
    let published = std::fs::read_to_string(&artifact)
        .ok()
        .and_then(|raw| serde_json::from_str::<Vec<Value>>(&raw).ok())
        .map(|v| v.len())
        .unwrap_or(0);
    json!({
        "report": read("report.json"),
        "sources": read("sources.json"),
        "published": published,
        "artifact_path": artifact.display().to_string(),
        "registry_bytes": std::fs::metadata(data.join("registry.json")).map(|m| m.len()).unwrap_or(0),
    })
}

#[tauri::command]
fn read_config(path: String) -> Result<Value, String> {
    let raw = std::fs::read_to_string(&path).map_err(|e| e.to_string())?;
    serde_json::from_str(&raw).map_err(|e| e.to_string())
}

/// Write a minimal default config when the file does not exist yet.
#[tauri::command]
fn ensure_config(path: String) -> Result<Value, String> {
    if let Ok(existing) = read_config(path.clone()) {
        return Ok(existing);
    }
    let cfg = serde_json::json!({
        "data_dir": "subd/data",
        "listen": "127.0.0.1:18081",
        "token_file": null,
        "collection": "all-open-whitelist",
        "interval_hours": 4,
        "sources": []
    });
    save_config(path, cfg.clone())?;
    Ok(cfg)
}

#[tauri::command]
fn save_config(path: String, config: Value) -> Result<(), String> {
    if Path::new(&path).exists() {
        let _ = std::fs::copy(&path, format!("{path}.bak"));
    }
    std::fs::write(
        &path,
        serde_json::to_string_pretty(&config).map_err(|e| e.to_string())?,
    )
    .map_err(|e| e.to_string())
}

#[tauri::command]
fn start_engine(
    state: tauri::State<Engine>,
    subd_bin: String,
    config: String,
    log: String,
) -> Result<String, String> {
    let mut guard = state.0.lock().unwrap();
    if let Some(child) = guard.as_mut() {
        if child.try_wait().map(|s| s.is_none()).unwrap_or(false) {
            return Err("already running".into());
        }
    }
    let out = std::fs::OpenOptions::new()
        .create(true)
        .append(true)
        .open(&log)
        .map_err(|e| e.to_string())?;
    let err = out.try_clone().map_err(|e| e.to_string())?;
    let child = Command::new(&subd_bin)
        .args(["run", &config])
        .stdout(Stdio::from(out))
        .stderr(Stdio::from(err))
        .spawn()
        .map_err(|e| e.to_string())?;
    let pid = child.id();
    *guard = Some(child);
    Ok(format!("started pid {pid}"))
}

#[tauri::command]
fn stop_engine(state: tauri::State<Engine>) -> Result<String, String> {
    let mut guard = state.0.lock().unwrap();
    match guard.take() {
        Some(mut child) => {
            let _ = child.kill();
            let _ = child.wait();
            Ok("stopped".into())
        }
        None => Err("not running".into()),
    }
}

#[tauri::command]
fn engine_running(state: tauri::State<Engine>) -> bool {
    let mut guard = state.0.lock().unwrap();
    if let Some(child) = guard.as_mut() {
        if child.try_wait().map(|s| s.is_none()).unwrap_or(false) {
            return true;
        }
        *guard = None;
    }
    false
}

#[tauri::command]
fn tail_log(path: String, lines: usize) -> Vec<String> {
    let Ok(raw) = std::fs::read_to_string(&path) else {
        return vec![];
    };
    let all: Vec<&str> = raw.lines().collect();
    all[all.len().saturating_sub(lines)..]
        .iter()
        .map(|s| s.to_string())
        .collect()
}

#[cfg_attr(mobile, tauri::mobile_entry_point)]
pub fn run() {
    tauri::Builder::default()
        .plugin(tauri_plugin_opener::init())
        .plugin(tauri_plugin_dialog::init())
        .manage(Engine(Mutex::new(None)))
        .invoke_handler(tauri::generate_handler![
            status,
            read_config,
            ensure_config,
            save_config,
            start_engine,
            stop_engine,
            engine_running,
            tail_log
        ])
        .run(tauri::generate_context!())
        .expect("error while running tauri application");
}

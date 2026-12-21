use serde_json::{json, Value};
use std::path::Path;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::thread::JoinHandle;
use std::time::Duration;

/// The embedded engine (build + check + serve loop) started from the UI.
struct Engine(Mutex<Option<EngineHandle>>);

struct EngineHandle {
    stop: Arc<AtomicBool>,
    handle: JoinHandle<()>,
}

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
fn start_engine(state: tauri::State<Engine>, config: String) -> Result<String, String> {
    let mut guard = state.0.lock().unwrap();
    if let Some(h) = guard.as_ref() {
        if !h.handle.is_finished() {
            return Err("already running".into());
        }
    }
    let cfg = subd::config::load_result(&config)?;
    subd::logging::enable_buffer();
    let stop = Arc::new(AtomicBool::new(false));
    let stop_thread = Arc::clone(&stop);
    let handle = std::thread::spawn(move || {
        let s_cfg = subd::server::ServerCfg {
            listen: cfg.listen.clone(),
            data_dir: cfg.data_dir.clone(),
            token: subd::config::read_token(&cfg),
            formats: cfg.formats.clone(),
        };
        std::thread::spawn(move || subd::server::serve(s_cfg));
        while !stop_thread.load(Ordering::SeqCst) {
            subd::engine::build(&cfg);
            if let Err(e) = subd::check::check(&cfg) {
                subd::logging::error(&format!("check: {e}"));
            }
            let secs = cfg.interval_hours.max(1) * 3600;
            let mut waited = 0;
            while waited < secs && !stop_thread.load(Ordering::SeqCst) {
                std::thread::sleep(Duration::from_secs(1));
                waited += 1;
            }
        }
        subd::logging::info("engine stopped");
    });
    *guard = Some(EngineHandle { stop, handle });
    Ok("engine started".into())
}

#[tauri::command]
fn stop_engine(state: tauri::State<Engine>) -> Result<String, String> {
    let guard = state.0.lock().unwrap();
    match guard.as_ref() {
        Some(h) => {
            h.stop.store(true, Ordering::SeqCst);
            Ok("stopping (the current sweep finishes first)".into())
        }
        None => Err("not running".into()),
    }
}

#[tauri::command]
fn engine_running(state: tauri::State<Engine>) -> bool {
    let guard = state.0.lock().unwrap();
    guard
        .as_ref()
        .map(|h| !h.handle.is_finished())
        .unwrap_or(false)
}

#[tauri::command]
fn engine_log(lines: usize) -> Vec<String> {
    subd::logging::recent(lines)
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
            engine_log,
            tail_log
        ])
        .run(tauri::generate_context!())
        .expect("error while running tauri application");
}

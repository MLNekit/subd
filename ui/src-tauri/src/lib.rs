use serde_json::{json, Value};
use std::path::Path;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::thread::JoinHandle;

/// The embedded engine (build + check + serve loop) started from the UI.
struct Engine {
    handle: Mutex<Option<EngineHandle>>,
    /// Number of restores/rollbacks writing the data dir: an engine started
    /// now would publish over the restored state. A counter, not a flag - two
    /// overlapping operations would clear a flag early. Incremented under
    /// `handle`'s lock, so it cannot interleave with the check in
    /// `start_engine`.
    maintenance: AtomicUsize,
}

impl Engine {
    /// Stop the engine (if any) and wait up to `limit` for its threads.
    /// Best effort: a probe (or source fetch) already running can outlast the
    /// limit - then the process exits anyway and a detached child may remain
    /// (its probe config is removed by the next sweep's cleanup).
    fn stop_and_wait(&self, limit: std::time::Duration) {
        let deadline = std::time::Instant::now() + limit;
        let guard = self.handle.lock().unwrap();
        let Some(h) = guard.as_ref() else { return };
        h.stop.store(true, Ordering::SeqCst);
        while (!h.engine.is_finished() || !h.server.is_finished())
            && std::time::Instant::now() < deadline
        {
            std::thread::sleep(std::time::Duration::from_millis(50));
        }
    }
}

struct EngineHandle {
    stop: Arc<AtomicBool>,
    engine: JoinHandle<()>,
    server: JoinHandle<()>,
}

impl EngineHandle {
    fn running(&self) -> bool {
        !self.engine.is_finished() || !self.server.is_finished()
    }
}

/// Counts one maintenance operation down even on an early return or a panic.
struct Maintenance<'a>(&'a AtomicUsize);

impl Drop for Maintenance<'_> {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::SeqCst);
    }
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
    // a device or history-like name would open something that is not the
    // artifact (on Windows even the console): report nothing instead
    let col = subd::config::CollectionCfg {
        name: collection,
        ..Default::default()
    };
    if let Some(p) = col.name_problem() {
        return json!({
            "report": null, "sources": null, "published": 0,
            "artifact_path": "", "registry_bytes": 0, "error": p,
        });
    }
    let artifact = data.join(format!("{}.json", col.name));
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

/// Published artifact history of a collection, newest first.
#[tauri::command]
fn history(config: String, collection: String) -> Result<Vec<Value>, String> {
    let cfg = subd::config::load_result(&config)?;
    // the same rule rollback applies: a separator or a reserved name is an
    // error, not a silently different collection
    let col = subd::config::CollectionCfg {
        name: collection,
        ..Default::default()
    };
    if let Some(p) = col.name_problem() {
        return Err(p);
    }
    Ok(
        subd::check::history_files(Path::new(&cfg.data_dir), &col.name)
            .iter()
            .rev()
            .map(|(stamp, path)| {
                json!({
                    "stamp": stamp,
                    "bytes": std::fs::metadata(path).map(|m| m.len()).unwrap_or(0),
                })
            })
            .collect(),
    )
}

fn rollback_inner(config: String, collection: String, stamp: String) -> Result<String, String> {
    let cfg = subd::config::load_result(&config)?;
    subd::engine::rollback(&cfg, &collection, &stamp)
}

/// Restore one history artifact; the current artifact is kept in history first.
#[tauri::command]
fn rollback(
    state: tauri::State<Engine>,
    config: String,
    collection: String,
    stamp: String,
) -> Result<String, String> {
    // the flag is set under the handle lock: a concurrent start_engine either
    // sees it or is already running (and then this refuses)
    let _busy = {
        let guard = state.handle.lock().unwrap();
        if guard.as_ref().map(EngineHandle::running).unwrap_or(false) {
            return Err(
                "stop the engine first: the next cycle would overwrite the rollback".into(),
            );
        }
        state.maintenance.fetch_add(1, Ordering::SeqCst);
        Maintenance(&state.maintenance)
    };
    rollback_inner(config, collection, stamp)
}

/// Snapshot the data dir into `<data_dir>/backups/`. `best_effort` is true
/// when a writer held the lock, so the copy may mix moments.
#[tauri::command(async)]
fn backup(config: String) -> Result<Value, String> {
    let cfg = subd::config::load_result(&config)?;
    let (path, locked) =
        subd::backup::snapshot_keep(std::path::Path::new(&cfg.data_dir), None, cfg.backup_keep)?;
    Ok(json!({"path": path.display().to_string(), "best_effort": !locked}))
}

/// The backups under `<data_dir>/backups`, newest first. `valid` means the
/// restore would accept it (manifest checked, every file present with its
/// recorded size).
#[tauri::command(async)]
fn backups(config: String) -> Result<Vec<Value>, String> {
    let cfg = subd::config::load_result(&config)?;
    let root = Path::new(&cfg.data_dir).join(subd::backup::BACKUPS_DIR);
    Ok(subd::backup::list(&root)?
        .into_iter()
        .map(|e| match e.summary {
            Some(s) => json!({
                "id": e.id,
                "name": e.name,
                "created": s.created,
                "files": s.files,
                "bytes": s.bytes,
                "valid": true,
                "link": e.link,
            }),
            // a partial or foreign directory (or a link): visible, but not
            // restorable - a link can still be deleted itself
            None => json!({"id": e.id, "name": e.name, "created": Value::Null, "files": 0, "bytes": 0, "valid": false, "link": e.link}),
        })
        .collect())
}

fn restore_backup_inner(config: String, name: String) -> Result<String, String> {
    let cfg = subd::config::load_result(&config)?;
    let root = Path::new(&cfg.data_dir).join(subd::backup::BACKUPS_DIR);
    let from = subd::backup::resolve(&root, &name)?;
    subd::backup::restore_keep(Path::new(&cfg.data_dir), &from, cfg.backup_keep)
}

fn delete_backup_inner(config: String, name: String) -> Result<String, String> {
    let cfg = subd::config::load_result(&config)?;
    subd::backup::remove(
        &Path::new(&cfg.data_dir).join(subd::backup::BACKUPS_DIR),
        &name,
    )
}

/// Delete one of the backups listed by [`backups`].
#[tauri::command(async)]
fn delete_backup(config: String, name: String) -> Result<String, String> {
    delete_backup_inner(config, name)
}

/// Restore one of the backups listed by [`backups`].
#[tauri::command(async)]
fn restore_backup(
    state: tauri::State<Engine>,
    config: String,
    name: String,
) -> Result<String, String> {
    let _busy = {
        let guard = state.handle.lock().unwrap();
        if guard.as_ref().map(EngineHandle::running).unwrap_or(false) {
            return Err("stop the engine first: the next cycle would overwrite the restore".into());
        }
        state.maintenance.fetch_add(1, Ordering::SeqCst);
        Maintenance(&state.maintenance)
    };
    restore_backup_inner(config, name)
}

fn engine_is_running(state: &tauri::State<Engine>) -> bool {
    state
        .handle
        .lock()
        .unwrap()
        .as_ref()
        .map(EngineHandle::running)
        .unwrap_or(false)
}

#[tauri::command]
fn read_config(path: String) -> Result<Value, String> {
    // the picker accepts any file: a size cap keeps a huge one out of memory
    let raw = subd::config::read_bounded(&path)?;
    serde_json::from_str(&raw).map_err(|e| e.to_string())
}

/// Write a minimal default config when the file does not exist yet.
#[tauri::command]
fn ensure_config(path: String) -> Result<Value, String> {
    if Path::new(&path).exists() {
        // Never overwrite an existing file, even one that fails to parse:
        // that would silently destroy the user's config.
        return read_config(path);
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
        // the UI promises a `.bak`: silently overwriting without it would
        // lose the only previous copy
        std::fs::copy(&path, format!("{path}.bak"))
            .map_err(|e| format!("cannot keep {path}.bak: {e}"))?;
    }
    let body = serde_json::to_string_pretty(&config).map_err(|e| e.to_string())?;
    subd::fsutil::write_atomic(Path::new(&path), body.as_bytes()).map_err(|e| e.to_string())
}

#[tauri::command]
fn start_engine(state: tauri::State<Engine>, config: String) -> Result<String, String> {
    let mut guard = state.handle.lock().unwrap();
    if state.maintenance.load(Ordering::SeqCst) > 0 {
        return Err("a restore or rollback is running - wait for it".into());
    }
    if let Some(h) = guard.take() {
        if h.running() {
            *guard = Some(h);
            return Err("already running".into());
        }
        let _ = h.engine.join();
        let _ = h.server.join();
    }
    let cfg = subd::config::load_result(&config)?;
    // like `serve`: the HTTP server must never see an unusable name
    for col in cfg.effective_collections() {
        if let Some(p) = col.name_problem() {
            return Err(p);
        }
    }
    let token = subd::config::read_token(&cfg)?;
    // Bind before spawning so a busy port is reported to the UI instead of
    // panicking silently inside a detached thread.
    let listener = subd::server::bind(&cfg.listen)
        .map_err(|e| format!("cannot listen on {}: {e}", cfg.listen))?;
    subd::logging::enable_buffer();
    if let Some(p) = subd::config::cheap_problem(&cfg) {
        subd::logging::warn(&format!(
            "config: {p} - starting anyway, the checks run every cycle"
        ));
    }
    let stop = Arc::new(AtomicBool::new(false));
    let stop_engine = Arc::clone(&stop);
    let stop_server = Arc::clone(&stop);
    let allowed = std::sync::Arc::new(std::sync::RwLock::new(
        cfg.effective_collections()
            .into_iter()
            .map(|c| c.name)
            .collect::<Vec<_>>(),
    ));
    let s_cfg = subd::server::ServerCfg {
        listen: cfg.listen.clone(),
        data_dir: cfg.data_dir.clone(),
        token,
        formats: cfg.formats.clone(),
        allowed: Arc::clone(&allowed),
        cache: Default::default(),
    };
    let server =
        std::thread::spawn(move || subd::server::serve_until(listener, s_cfg, &stop_server));
    let allowed_engine = Arc::clone(&allowed);
    let engine = std::thread::spawn(move || {
        // like `subd run`: reload each cycle; a broken edit keeps the previous
        // config (with a logged error) instead of skipping the cycle
        let mut cfg = cfg;
        while !stop_engine.load(Ordering::SeqCst) {
            // errors are already logged; the cycle continues with the last pool
            let _ = subd::engine::build_stoppable(&cfg, &stop_engine);
            match subd::check::check_stoppable(&cfg, &stop_engine) {
                // expose the new collection list only after a sweep that
                // published it (a stopped sweep publishes nothing)
                Ok(subd::check::Sweep::Published) => {
                    *allowed_engine.write().unwrap_or_else(|e| e.into_inner()) = cfg
                        .effective_collections()
                        .into_iter()
                        .map(|c| c.name)
                        .collect();
                }
                // a kept collection may have no artifact: keep the old list
                Ok(subd::check::Sweep::Partial | subd::check::Sweep::Stopped) => {}
                Err(e) => subd::logging::error(&format!("check: {e}")),
            }
            // re-read after the sweep: an edit made while it ran applies to
            // the next cycle (a broken one keeps the previous config)
            subd::config::reload_into(&config, &mut cfg);
            let secs = cfg.interval_hours.max(1).saturating_mul(3600);
            // a fixed config edit ends the wait instead of costing the interval
            subd::config::wait_reloading(&config, &mut cfg, secs, &stop_engine, 60);
        }
        subd::logging::info("engine stopped");
    });
    *guard = Some(EngineHandle {
        stop,
        engine,
        server,
    });
    Ok("engine started".into())
}

#[tauri::command]
fn stop_engine(state: tauri::State<Engine>) -> Result<String, String> {
    let guard = state.handle.lock().unwrap();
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
    engine_is_running(&state)
}

#[tauri::command]
fn engine_log(lines: usize) -> Vec<String> {
    subd::logging::recent(lines)
}

/// The last `lines` lines of a file, reading a bounded window from the end: a
/// multi-GB log must not be loaded into memory for a 40-line preview.
#[tauri::command]
fn tail_log(path: String, lines: usize) -> Vec<String> {
    use std::io::{Read, Seek, SeekFrom};
    const WINDOW: u64 = 256 * 1024;
    let Ok(mut f) = std::fs::File::open(&path) else {
        return vec![];
    };
    let len = f.metadata().map(|m| m.len()).unwrap_or(0);
    let start = len.saturating_sub(WINDOW);
    if f.seek(SeekFrom::Start(start)).is_err() {
        return vec![];
    }
    let mut buf = Vec::new();
    if f.take(WINDOW).read_to_end(&mut buf).is_err() {
        return vec![];
    }
    let text = String::from_utf8_lossy(&buf);
    let mut all: Vec<&str> = text.lines().collect();
    // the first line is likely cut mid-way when the window did not reach 0
    if start > 0 && !all.is_empty() {
        all.remove(0);
    }
    all[all.len().saturating_sub(lines)..]
        .iter()
        .map(|s| s.to_string())
        .collect()
}

#[cfg_attr(mobile, tauri::mobile_entry_point)]
pub fn run() {
    let app = tauri::Builder::default()
        .plugin(tauri_plugin_opener::init())
        .plugin(tauri_plugin_dialog::init())
        .manage(Engine {
            handle: Mutex::new(None),
            maintenance: AtomicUsize::new(0),
        })
        .invoke_handler(tauri::generate_handler![
            status,
            history,
            rollback,
            backup,
            backups,
            restore_backup,
            delete_backup,
            read_config,
            ensure_config,
            save_config,
            start_engine,
            stop_engine,
            engine_running,
            engine_log,
            tail_log
        ])
        .build(tauri::generate_context!())
        .expect("error while building the tauri application");
    app.run(|handle, event| {
        use tauri::Manager;
        if let tauri::RunEvent::ExitRequested { .. } = event {
            if let Some(engine) = handle.try_state::<Engine>() {
                // closing the window must not leave the detached Xray/curl
                // probe children behind: stop the loop and give the sweep a
                // moment before the process ends
                engine.stop_and_wait(std::time::Duration::from_secs(8));
            }
        }
    });
}

#[cfg(test)]
mod tests {
    use super::*;

    fn scratch(name: &str) -> std::path::PathBuf {
        let dir = std::env::temp_dir().join(name);
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    // A directory link for the containment tests (a junction needs no admin
    // rights on Windows; a symlink is enough on unix).
    #[cfg(windows)]
    fn junction(link: &std::path::Path, target: &std::path::Path) -> bool {
        std::process::Command::new("cmd")
            .args(["/C", "mklink", "/J"])
            .arg(link)
            .arg(target)
            .output()
            .map(|o| o.status.success())
            .unwrap_or(false)
    }

    #[cfg(not(windows))]
    fn junction(link: &std::path::Path, target: &std::path::Path) -> bool {
        std::os::unix::fs::symlink(target, link).is_ok()
    }

    #[test]
    fn status_never_leaves_the_data_dir() {
        let dir = scratch("subd_ui_test_status");
        std::fs::write(dir.join("main.json"), r#"[{"a":1},{"a":2}]"#).unwrap();
        let parent = dir.parent().unwrap();
        std::fs::write(parent.join("outside.json"), r#"[{"a":1},{"a":2},{"a":3}]"#).unwrap();
        let d = dir.to_string_lossy().into_owned();
        assert_eq!(status(d.clone(), "main".into())["published"], 2);
        // a traversal name is refused, never read outside
        let bad = status(d, "..\\outside".into());
        assert_eq!(bad["published"], 0);
        assert!(bad["error"].is_string(), "{bad}");
    }

    #[test]
    fn tail_log_reads_only_the_end() {
        let dir = scratch("subd_ui_test_tail");
        let p = dir.join("engine.log");
        std::fs::write(&p, "one\ntwo\nthree\nfour\nfive\n").unwrap();
        let path = p.to_string_lossy().into_owned();
        assert_eq!(tail_log(path.clone(), 2), vec!["four", "five"]);
        assert_eq!(tail_log(path.clone(), 100).len(), 5);
        // bigger than the read window: the end is still exact
        let mut big = String::new();
        for i in 0..20_000 {
            big.push_str(&format!("line-{i:05}-xxxxxxxxxxxxxxxxxxxx\n"));
        }
        std::fs::write(&p, &big).unwrap();
        assert_eq!(
            tail_log(path.clone(), 1),
            vec!["line-19999-xxxxxxxxxxxxxxxxxxxx"]
        );
        assert_eq!(tail_log(path, 3).len(), 3);
        assert!(tail_log("definitely-missing".into(), 5).is_empty());
    }

    #[test]
    fn history_and_rollback_work_through_the_config() {
        let dir = scratch("subd_ui_test_history");
        let data = dir.join("data");
        std::fs::create_dir_all(&data).unwrap();
        std::fs::write(
            data.join("main.json"),
            r#"[{"type":"vless","server":"new.com","port":443}]"#,
        )
        .unwrap();
        std::fs::write(
            data.join("main.2026-12-21T00-00-00Z.json"),
            r#"[{"type":"vless","server":"old.com","port":443}]"#,
        )
        .unwrap();
        std::fs::write(
            data.join("main.2026-12-20T00-00-00Z.json"),
            r#"[{"type":"vless","server":"older.com","port":443}]"#,
        )
        .unwrap();
        let cfg_path = dir.join("config.json");
        std::fs::write(
            &cfg_path,
            format!(
                r#"{{"sources":[],"collection":"main","data_dir":"{}"}}"#,
                data.to_string_lossy().replace('\\', "/")
            ),
        )
        .unwrap();
        let p = cfg_path.to_string_lossy().into_owned();
        let h = history(p.clone(), "main".into()).unwrap();
        // newest first
        assert_eq!(h[0]["stamp"], "2026-12-21T00-00-00Z");
        assert_eq!(h[1]["stamp"], "2026-12-20T00-00-00Z");
        // an unsafe name is refused exactly like rollback refuses it
        assert!(history(p.clone(), "..\\outside".into()).is_err());
        assert!(history(p.clone(), "sub/main".into()).is_err());
        let msg = rollback_inner(p.clone(), "main".into(), "2026-12-20T00-00-00Z".into()).unwrap();
        assert!(msg.contains("1 nodes"), "{msg}");
        assert!(std::fs::read_to_string(data.join("main.json"))
            .unwrap()
            .contains("older.com"));
        // the replaced artifact was kept: the rollback is reversible
        assert_eq!(subd::check::history_files(&data, "main").len(), 3);
        assert!(rollback_inner(p, "main".into(), "1999-01-01T00-00-00Z".into()).is_err());
    }

    #[test]
    fn backup_command_writes_a_snapshot() {
        let dir = scratch("subd_ui_test_backup");
        let data = dir.join("data");
        std::fs::create_dir_all(&data).unwrap();
        std::fs::write(data.join("registry.json"), "{}").unwrap();
        let cfg_path = dir.join("config.json");
        let cfg = |data_dir: &Path| {
            std::fs::write(
                &cfg_path,
                format!(
                    r#"{{"sources":[],"data_dir":"{}"}}"#,
                    data_dir.to_string_lossy().replace('\\', "/")
                ),
            )
            .unwrap();
            cfg_path.to_string_lossy().into_owned()
        };
        let out = backup(cfg(&data)).unwrap();
        // no writer: the copy ran under the shared lock
        assert_eq!(out["best_effort"], false);
        let out = out["path"].as_str().unwrap().to_string();
        let path = std::path::Path::new(&out);
        assert!(out.contains("backups"), "{out}");
        assert!(path.join("manifest.json").exists(), "{out}");
        assert!(path.join("registry.json").exists(), "{out}");
        // a writer holds the exclusive lock: the copy still runs, best effort
        let lock = subd::lock::DataLock::acquire(&data).unwrap();
        assert_eq!(backup(cfg(&data)).unwrap()["best_effort"], true);
        drop(lock);
        // a missing data dir is an error, not an empty backup
        assert!(backup(cfg(&dir.join("missing"))).is_err());
    }

    #[test]
    fn backups_list_and_restore_through_the_config() {
        let dir = scratch("subd_ui_test_backups");
        let data = dir.join("data");
        std::fs::create_dir_all(&data).unwrap();
        std::fs::write(data.join("main.json"), "old").unwrap();
        let cfg_path = dir.join("config.json");
        std::fs::write(
            &cfg_path,
            format!(
                r#"{{"sources":[],"collection":"main","data_dir":"{}"}}"#,
                data.to_string_lossy().replace('\\', "/")
            ),
        )
        .unwrap();
        let p = cfg_path.to_string_lossy().into_owned();
        let out = backup(p.clone()).unwrap();
        let path = out["path"].as_str().unwrap();
        let name = Path::new(path)
            .file_name()
            .unwrap()
            .to_string_lossy()
            .into_owned();
        let list = backups(p.clone()).unwrap();
        assert_eq!(list.len(), 1, "{list:?}");
        assert_eq!(list[0]["name"], name);
        assert_eq!(list[0]["valid"], true);
        assert_eq!(list[0]["files"], 1);
        assert!(list[0]["created"].is_string());
        assert!(list[0]["bytes"].as_u64().unwrap() > 0);
        // a directory without a manifest is listed but not restorable
        std::fs::create_dir_all(data.join("backups").join("broken")).unwrap();
        let list = backups(p.clone()).unwrap();
        assert_eq!(list.len(), 2, "{list:?}");
        assert_eq!(list.iter().filter(|b| b["valid"] == false).count(), 1);
        assert!(restore_backup_inner(p.clone(), "broken".into()).is_err());
        // change the state, then restore the listed backup
        std::fs::write(data.join("main.json"), "new").unwrap();
        let msg = restore_backup_inner(p.clone(), name.clone()).unwrap();
        assert!(msg.contains("restored 1 file(s)"), "{msg}");
        assert_eq!(
            std::fs::read_to_string(data.join("main.json")).unwrap(),
            "old"
        );
        // a decoy outside the backups dir: without the name/containment checks
        // the restore would find a valid manifest there
        let decoy = data.join("decoy");
        std::fs::create_dir_all(&decoy).unwrap();
        let src = data.join("backups").join(&name);
        for f in ["manifest.json", "main.json"] {
            std::fs::copy(src.join(f), decoy.join(f)).unwrap();
        }
        assert!(restore_backup_inner(p, "..\\decoy".into()).is_err());
    }

    #[test]
    fn delete_backup_removes_only_inside_the_backups_dir() {
        let dir = scratch("subd_ui_test_backup_delete");
        let data = dir.join("data");
        std::fs::create_dir_all(&data).unwrap();
        std::fs::write(data.join("main.json"), "x").unwrap();
        let cfg_path = dir.join("config.json");
        std::fs::write(
            &cfg_path,
            format!(
                r#"{{"sources":[],"collection":"main","data_dir":"{}"}}"#,
                data.to_string_lossy().replace('\\', "/")
            ),
        )
        .unwrap();
        let p = cfg_path.to_string_lossy().into_owned();
        let out = backup(p.clone()).unwrap();
        let name = Path::new(out["path"].as_str().unwrap())
            .file_name()
            .unwrap()
            .to_string_lossy()
            .into_owned();
        assert_eq!(backups(p.clone()).unwrap().len(), 1);
        delete_backup_inner(p.clone(), name).unwrap();
        assert!(backups(p.clone()).unwrap().is_empty());
        // the backups dir itself, a traversal name and a missing one are refused
        assert!(delete_backup_inner(p.clone(), "..".into()).is_err());
        assert!(delete_backup_inner(p.clone(), "missing".into()).is_err());
    }

    #[test]
    fn delete_backup_refuses_links_and_cleans_invalid_dirs() {
        let dir = scratch("subd_ui_test_backup_links");
        let data = dir.join("data");
        std::fs::create_dir_all(&data).unwrap();
        std::fs::write(data.join("main.json"), "x").unwrap();
        let cfg_path = dir.join("config.json");
        std::fs::write(
            &cfg_path,
            format!(
                r#"{{"sources":[],"collection":"main","data_dir":"{}"}}"#,
                data.to_string_lossy().replace('\\', "/")
            ),
        )
        .unwrap();
        let p = cfg_path.to_string_lossy().into_owned();
        let out = backup(p.clone()).unwrap();
        let name = Path::new(out["path"].as_str().unwrap())
            .file_name()
            .unwrap()
            .to_string_lossy()
            .into_owned();
        let root = data.join("backups");
        // an invalid directory (no manifest) is exactly what delete is for
        std::fs::create_dir_all(root.join("broken")).unwrap();
        delete_backup_inner(p.clone(), "broken".into()).unwrap();
        assert!(!root.join("broken").exists());
        // a dot name is a normal directory, not a traversal
        std::fs::create_dir_all(root.join(".old")).unwrap();
        assert_eq!(
            backups(p.clone())
                .unwrap()
                .iter()
                .filter(|b| b["name"] == ".old")
                .count(),
            1
        );
        delete_backup_inner(p.clone(), ".old".into()).unwrap();
        // a link inside backups that points outside is not followed
        let outside = dir.join("outside");
        std::fs::create_dir_all(&outside).unwrap();
        std::fs::write(outside.join("keep.txt"), "keep").unwrap();
        if junction(&root.join("evil"), &outside) {
            // listed as an invalid entry, never restorable, but deletable -
            // and deleting removes the link, not what it points at
            let listed = backups(p.clone()).unwrap();
            let evil = listed
                .iter()
                .find(|b| b["name"] == "evil")
                .expect("link not listed");
            assert_eq!(evil["valid"], false);
            assert_eq!(evil["link"], true);
            assert!(restore_backup_inner(p.clone(), "evil".into()).is_err());
            assert!(delete_backup_inner(p.clone(), "evil".into()).is_ok());
            assert!(!root.join("evil").exists());
            assert!(outside.join("keep.txt").exists());
        }
        // ... and a link to the backups dir itself removes only the link
        if junction(&root.join("self"), &root) {
            assert!(delete_backup_inner(p.clone(), "self".into()).is_ok());
            assert!(!root.join("self").exists());
            assert!(root.join(&name).exists());
        }
        // a link to a *valid* backup is still never listed as restorable
        if junction(&root.join("alias"), &root.join(&name)) {
            let listed = backups(p.clone()).unwrap();
            let alias = listed.iter().find(|b| b["name"] == "alias").unwrap();
            assert_eq!(alias["valid"], false);
            assert_eq!(alias["link"], true);
            assert!(delete_backup_inner(p.clone(), "alias".into()).is_ok());
            assert!(!root.join("alias").exists());
            assert!(root.join(&name).exists());
        }
        // a dangling junction is still listed and removable
        let gone = dir.join("gone");
        std::fs::create_dir_all(&gone).unwrap();
        if junction(&root.join("dangling"), &gone) {
            std::fs::remove_dir_all(&gone).unwrap();
            let listed = backups(p.clone()).unwrap();
            assert!(listed.iter().any(|b| b["name"] == "dangling"), "{listed:?}");
            assert!(delete_backup_inner(p.clone(), "dangling".into()).is_ok());
            assert!(!root.join("dangling").exists());
        }
    }

    #[test]
    fn ensure_config_never_overwrites_an_existing_file() {
        let dir = scratch("subd_ui_test_config");
        let path = dir.join("config.json");
        let p = path.to_string_lossy().into_owned();
        // created when missing
        let created = ensure_config(p.clone()).unwrap();
        assert!(path.exists());
        assert_eq!(created["collection"], "all-open-whitelist");
        // an existing but corrupt file is reported, not replaced
        std::fs::write(&path, "{not json").unwrap();
        assert!(ensure_config(p.clone()).is_err());
        assert_eq!(std::fs::read_to_string(&path).unwrap(), "{not json");
        // save_config writes atomically and keeps a .bak of the previous file
        let v: Value = serde_json::from_str(r#"{"sources":[]}"#).unwrap();
        save_config(p.clone(), v).unwrap();
        assert!(dir.join("config.json.bak").exists());
        assert_eq!(read_config(p).unwrap()["sources"], serde_json::json!([]));
    }
}

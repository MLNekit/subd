//! subd - self-hosted subscription service for the VPN pool.
//!
//! One binary, one config file, one data directory:
//!   subd build [config]      fetch sources -> parse -> dedup -> pool.json
//!   subd check [config]      probe the pool, publish the working artifact
//!   subd serve [config]      HTTP server for the published artifact
//!   subd run   [config]      scheduler: build + check + serve
//!   subd validate [config]   check the config, paths and permissions
//!   subd status [config]     last sweep, registry and artifact summary
//!   subd bench [config]      per-phase timings on the current pool
//!   subd backup [config] [dir]  copy the data dir into a timestamped backup
//!   subd restore <backup-dir> [config]  restore a backup
//!   subd --version           print the version

use subd::config::{
    Config, cheap_problem, collections_problem, load, load_result, read_token, reload_into,
    token_mode_problem, wait_reloading,
};
use subd::{backup, check, engine, logging, server};

fn usage() -> &'static str {
    "usage: subd <command> [config]\n\n\
     commands:\n  \
     build     fetch sources -> pool.json\n  \
     check     probe the pool -> publish the artifact\n  \
     serve     HTTP server for the published artifact\n  \
     run       build + check + serve on an interval\n  \
     validate  check the config, paths and permissions\n  \
     status    last sweep, registry and artifact summary\n  \
     nodes     [config] [--limit N] registry entries (no credentials)\n  \
     history   published artifact history\n  \
     rollback  <collection> <stamp> [config] restore a history artifact\n  \
     export    <format> [artifact.json] render an artifact (stdin if omitted)\n  \
     bench     per-phase timings on the current pool\n  \
     backup    [config] [dir] copy the data dir into a timestamped backup\n  \
     restore   <backup-dir> [config] restore a backup (current state kept)\n  \
     backups   [config] [dir] list the backups\n  \
     backup-rm <name> [config] [dir] delete one backup\n\n\
     --version  print the version\n"
}

fn main() {
    // a non-UTF-8 argument is legal on unix: report it, do not panic
    let mut args: Vec<String> = Vec::new();
    for (i, a) in std::env::args_os().enumerate() {
        match a.into_string() {
            Ok(s) => args.push(s),
            // argv[0] is never used: the binary path itself may be non-UTF-8
            Err(_) if i == 0 => args.push(String::new()),
            Err(a) => {
                eprintln!(
                    "error: argument is not valid UTF-8: {}",
                    a.to_string_lossy()
                );
                std::process::exit(2);
            }
        }
    }
    let cmd = args.get(1).map(String::as_str).unwrap_or("");
    let cfg = args
        .get(2)
        .map(String::as_str)
        .unwrap_or("subd/config.json");
    match cmd {
        "build" => {
            if let Err(e) = engine::build(&load(cfg)) {
                eprintln!("error: {e}");
                std::process::exit(1);
            }
        }
        "check" => {
            let cfg = load(cfg);
            // like `run`: Ctrl-C stops between probes and keeps finished
            // results (the registry and the probe temp files stay consistent)
            install_stop_handler();
            match check::check_stoppable(&cfg, &STOP) {
                // interrupted before publishing: do not report success to a
                // script (130 = the interrupted code; the handler does not say
                // which signal stopped the run)
                Ok(check::Sweep::Stopped) => std::process::exit(130),
                Ok(check::Sweep::Published) => {}
                // some collection kept its previous artifact: the report says
                // ok: false, so a script must not read the run as success
                Ok(check::Sweep::Partial) => {
                    eprintln!(
                        "error: some collections kept their previous artifact - see report.json"
                    );
                    std::process::exit(1);
                }
                // also when a stop raced the failure: the cause is reported
                Err(e) => {
                    // a one-shot command reports to stderr (like `build`), the
                    // daemon keeps its log on stdout
                    eprintln!("error: {e}");
                    std::process::exit(1);
                }
            }
        }
        "serve" => serve_cmd(cfg),
        "run" => run(cfg),
        "validate" => {
            let code = match load_result(cfg) {
                Ok(c) => engine::validate(cfg, &c),
                Err(e) => {
                    eprintln!("error: {e}");
                    1
                }
            };
            std::process::exit(code);
        }
        "status" => print!("{}", engine::status(cfg, &load(cfg))),
        "nodes" => {
            let mut limit = 50usize;
            let mut cfg_path = "subd/config.json";
            let mut i = 2;
            while i < args.len() {
                if args[i] == "--limit" {
                    match args.get(i + 1).and_then(|n| n.parse::<usize>().ok()) {
                        Some(n) => {
                            limit = n;
                            i += 2;
                        }
                        // a silently ignored value would hide the config path
                        None => {
                            eprintln!("usage: subd nodes [config] [--limit N]");
                            std::process::exit(2);
                        }
                    }
                } else if let Some(n) = args[i].strip_prefix("--limit=") {
                    match n.parse::<usize>() {
                        Ok(n) => {
                            limit = n;
                            i += 1;
                        }
                        Err(_) => {
                            eprintln!("usage: subd nodes [config] [--limit N]");
                            std::process::exit(2);
                        }
                    }
                } else if args[i].starts_with('-') {
                    // a typo'd flag must not silently replace the config path
                    eprintln!("usage: subd nodes [config] [--limit N]");
                    std::process::exit(2);
                } else {
                    cfg_path = args[i].as_str();
                    i += 1;
                }
            }
            print!("{}", engine::nodes(&load(cfg_path), limit));
        }
        "history" => print!("{}", engine::history(&load(cfg))),
        "rollback" => {
            let collection = args.get(2).map(String::as_str).unwrap_or("");
            let stamp = args.get(3).map(String::as_str).unwrap_or("");
            // arguments first: a usage error is 2, not a config read error
            if collection.is_empty() || stamp.is_empty() {
                eprintln!("usage: subd rollback <collection> <stamp> [config]");
                std::process::exit(2);
            }
            let cfg_path = args
                .get(4)
                .map(String::as_str)
                .unwrap_or("subd/config.json");
            match engine::rollback(&load(cfg_path), collection, stamp) {
                Ok(msg) => println!("{msg}"),
                Err(e) => {
                    eprintln!("error: {e}");
                    std::process::exit(1);
                }
            }
        }
        "export" => {
            let fmt = args.get(2).map(String::as_str).unwrap_or("");
            // validate before reading: a typo must not wait for stdin EOF
            if !engine::EXPORT_FORMATS.contains(&fmt) {
                eprintln!(
                    "error: unknown format {fmt}: {}",
                    engine::EXPORT_FORMATS.join("|")
                );
                // a bad argument is a usage error, like an unknown command
                std::process::exit(2);
            }
            let path = args.get(3).map(String::as_str).unwrap_or("-");
            let input: Result<String, String> = if path == "-" {
                std::io::read_to_string(std::io::stdin()).map_err(|e| e.to_string())
            } else {
                std::fs::read_to_string(path).map_err(|e| format!("cannot read {path}: {e}"))
            };
            match input.and_then(|s| engine::export(fmt, s.as_str())) {
                Ok(out) => {
                    print!("{out}");
                    if !out.ends_with('\n') {
                        println!();
                    }
                }
                Err(e) => {
                    eprintln!("error: {e}");
                    std::process::exit(1);
                }
            }
        }
        "bench" => print!("{}", engine::bench_report(&load(cfg))),
        "backup" => {
            let cfg = load(cfg);
            let target = args.get(3).map(String::as_str);
            match backup::snapshot_keep(
                std::path::Path::new(&cfg.data_dir),
                target.map(std::path::Path::new),
                cfg.backup_keep,
            ) {
                Ok((path, _)) => println!("backup: {}", path.display()),
                Err(e) => {
                    eprintln!("error: {e}");
                    std::process::exit(1);
                }
            }
        }
        "backups" => {
            // an explicit dir needs no config at all
            let root = match args.get(3) {
                Some(dir) => std::path::PathBuf::from(dir),
                None => std::path::PathBuf::from(&load(cfg).data_dir).join(backup::BACKUPS_DIR),
            };
            match engine::backups_text(&root) {
                Ok(text) => print!("{text}"),
                Err(e) => {
                    eprintln!("error: {e}");
                    std::process::exit(1);
                }
            }
        }
        "backup-rm" => {
            let name = args.get(2).map(String::as_str).unwrap_or("");
            if name.is_empty() {
                eprintln!("usage: subd backup-rm <name> [config] [dir]");
                std::process::exit(2);
            }
            let root = match args.get(4) {
                Some(dir) => std::path::PathBuf::from(dir),
                None => {
                    let cfg_path = args
                        .get(3)
                        .map(String::as_str)
                        .unwrap_or("subd/config.json");
                    std::path::PathBuf::from(&load(cfg_path).data_dir).join(backup::BACKUPS_DIR)
                }
            };
            match backup::remove(&root, name) {
                Ok(msg) => println!("{msg}"),
                Err(e) => {
                    eprintln!("error: {e}");
                    std::process::exit(1);
                }
            }
        }
        "restore" => {
            let from = args.get(2).map(String::as_str).unwrap_or("");
            if from.is_empty() {
                eprintln!("usage: subd restore <backup-dir> [config]");
                std::process::exit(2);
            }
            let cfg_path = args
                .get(3)
                .map(String::as_str)
                .unwrap_or("subd/config.json");
            let cfg = load(cfg_path);
            match backup::restore_keep(
                std::path::Path::new(&cfg.data_dir),
                std::path::Path::new(from),
                cfg.backup_keep,
            ) {
                Ok(msg) => println!("{msg}"),
                Err(e) => {
                    eprintln!("error: {e}");
                    std::process::exit(1);
                }
            }
        }
        "-V" | "--version" | "version" => println!("subd {}", env!("CARGO_PKG_VERSION")),
        "help" | "-h" | "--help" => print!("{}", usage()),
        _ => {
            eprint!("{}", usage());
            std::process::exit(2);
        }
    }
}

static STOP: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);

fn stop_requested() -> bool {
    STOP.load(std::sync::atomic::Ordering::SeqCst)
}

/// Ctrl-C, SIGTERM and SIGHUP ask the running loop to stop between probes
/// (`ctrlc/termination` maps the last two on unix): a killed parent would
/// leave the probe children behind.
fn install_stop_handler() {
    if let Err(e) = ctrlc::set_handler(|| {
        STOP.store(true, std::sync::atomic::Ordering::SeqCst);
    }) {
        // no graceful stop then: say it, a silent loss would only show up as
        // orphaned probe children after the next SIGTERM
        logging::warn(&format!("cannot install the stop handler: {e}"));
    }
}

/// The service reads the token file as-is: a mode open to other users is a
/// warning here (`validate` reports it as a problem).
fn warn_token_mode(cfg: &Config) {
    if let Some(tf) = &cfg.token_file
        && let Some(p) = token_mode_problem(tf)
    {
        logging::warn(&p);
    }
}

/// An unusable collection name (unsafe, or a duplicate that would write one
/// artifact twice) would fail at the first artifact write: refuse it before
/// anything starts.
fn require_usable_names(cfg: &Config) {
    if let Some(p) = collections_problem(cfg) {
        logging::error(&p);
        std::process::exit(1);
    }
}

fn serve_cmd(cfg_path: &str) {
    // a stop signal must end the accept loop: as container PID 1 the default
    // SIGTERM disposition is ignored, so docker stop would wait and SIGKILL
    install_stop_handler();
    let cfg = load(cfg_path);
    require_usable_names(&cfg);
    warn_token_mode(&cfg);
    let token = match read_token(&cfg) {
        Ok(t) => t,
        Err(e) => {
            logging::error(&e);
            std::process::exit(1);
        }
    };
    let listener = match server::bind(&cfg.listen) {
        Ok(l) => l,
        Err(e) => {
            logging::error(&format!("cannot listen on {}: {e}", cfg.listen));
            std::process::exit(1);
        }
    };
    server::serve_until(
        listener,
        server_cfg(
            &cfg,
            token,
            std::sync::Arc::new(std::sync::RwLock::new(allowed_names(&cfg))),
        ),
        &STOP,
    );
}

fn server_cfg(cfg: &Config, token: Option<String>, allowed: Allowed) -> server::ServerCfg {
    server::ServerCfg {
        listen: cfg.listen.clone(),
        data_dir: cfg.data_dir.clone(),
        token,
        formats: cfg.formats.clone(),
        allowed,
        cache: Default::default(),
    }
}

type Allowed = std::sync::Arc<std::sync::RwLock<Vec<String>>>;

fn allowed_names(cfg: &Config) -> Vec<String> {
    cfg.effective_collections()
        .into_iter()
        .map(|c| c.name)
        .collect()
}

fn run(cfg_path: &str) {
    // before anything else: a stop signal during startup (systemd/docker stop
    // racing the bind) must set the flag, not kill the process mid-init
    install_stop_handler();
    // the first load must succeed (there is nothing to fall back to); later
    // edits may be broken and are retried on the next cycle
    let mut cfg = load(cfg_path);
    // like `serve`: the HTTP server must never see an unusable name
    require_usable_names(&cfg);
    warn_token_mode(&cfg);
    if let Some(p) = cheap_problem(&cfg) {
        logging::warn(&format!(
            "config: {p} - starting anyway, the checks run every cycle"
        ));
    }
    let token = match read_token(&cfg) {
        Ok(t) => t,
        Err(e) => {
            logging::error(&e);
            std::process::exit(1);
        }
    };
    let listener = match server::bind(&cfg.listen) {
        Ok(l) => l,
        Err(e) => {
            logging::error(&format!("cannot listen on {}: {e}", cfg.listen));
            std::process::exit(1);
        }
    };
    let allowed: Allowed = std::sync::Arc::new(std::sync::RwLock::new(allowed_names(&cfg)));
    let s_cfg = server_cfg(&cfg, token, allowed.clone());
    let server = std::thread::spawn(move || server::serve_until(listener, s_cfg, &STOP));
    let mut server_died = false;
    while !stop_requested() {
        // a dead HTTP server would leave a sweeping daemon nobody can query:
        // stop instead of running on deaf
        if server.is_finished() {
            logging::error("the HTTP server stopped - exiting");
            server_died = true;
            break;
        }
        logging::info(&format!("=== cycle {} ===", check::now_iso()));
        // errors are already logged; the cycle continues with the last pool
        let _ = engine::build_stoppable(&cfg, &STOP);
        match check::check_stoppable(&cfg, &STOP) {
            // the server serves the collection list only after the sweep that
            // published it succeeded (a stopped sweep published nothing)
            Ok(check::Sweep::Published) => {
                *allowed.write().unwrap_or_else(|e| e.into_inner()) = allowed_names(&cfg);
            }
            // a kept collection may have no artifact: keep the old served list
            Ok(check::Sweep::Partial | check::Sweep::Stopped) => {}
            Err(e) => logging::error(&format!("check: {e}")),
        }
        // re-read after the sweep: an edit made while it ran applies to the
        // next cycle (a broken one keeps the previous config)
        reload_into(cfg_path, &mut cfg);
        let secs = cfg.interval_hours.max(1).saturating_mul(3600);
        // a fixed config edit ends the wait instead of costing the interval
        wait_reloading(cfg_path, &mut cfg, secs, &STOP, 60);
    }
    if server_died && !stop_requested() {
        // not a clean stop: systemd's Restart=on-failure must see it
        std::process::exit(1);
    }
    logging::info("stop requested, exiting");
}

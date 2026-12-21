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

use std::time::Duration;
use subd::config::{load, load_result, read_token};
use subd::{check, engine, logging, server};

fn main() {
    let args: Vec<String> = std::env::args().collect();
    let cmd = args.get(1).map(String::as_str).unwrap_or("help");
    let cfg = args.get(2).map(String::as_str).unwrap_or("subd/config.json");
    match cmd {
        "build" => engine::build(&load(cfg)),
        "check" => {
            let cfg = load(cfg);
            if let Err(e) = check::check(&cfg) {
                logging::error(&format!("check: {e}"));
                std::process::exit(1);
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
        "bench" => print!("{}", engine::bench_report(&load(cfg))),
        _ => {
            eprintln!(
                "usage: subd build|check|serve|run|validate|status|bench [config]"
            );
            std::process::exit(2);
        }
    }
}

static STOP: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);

fn stop_requested() -> bool {
    STOP.load(std::sync::atomic::Ordering::SeqCst)
}

fn serve_cmd(cfg_path: &str) {
    let cfg = load(cfg_path);
    let token = read_token(&cfg);
    server::serve(server::ServerCfg {
        listen: cfg.listen,
        data_dir: cfg.data_dir,
        token,
        formats: cfg.formats,
    });
}

fn run(cfg_path: &str) {
    let cfg = load(cfg_path);
    let s_cfg = server::ServerCfg {
        listen: cfg.listen.clone(),
        data_dir: cfg.data_dir.clone(),
        token: read_token(&cfg),
        formats: cfg.formats.clone(),
    };
    std::thread::spawn(move || server::serve(s_cfg));
    let _ = ctrlc::set_handler(|| {
        STOP.store(true, std::sync::atomic::Ordering::SeqCst);
    });
    while !stop_requested() {
        let cfg = load(cfg_path);
        logging::info(&format!("=== cycle {} ===", check::now_iso()));
        engine::build(&cfg);
        if let Err(e) = check::check(&cfg) {
            logging::error(&format!("check: {e}"));
        }
        let secs = cfg.interval_hours.max(1) * 3600;
        let mut waited = 0;
        while waited < secs && !stop_requested() {
            std::thread::sleep(Duration::from_secs(1));
            waited += 1;
        }
    }
    logging::info("stop requested, exiting");
}

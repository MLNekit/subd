//! Tiny leveled logger. Level comes from `SUBD_LOG` (error|warn|info|debug),
//! default `info`.

use std::sync::OnceLock;

#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Level {
    Error = 1,
    Warn = 2,
    Info = 3,
    Debug = 4,
}

static LEVEL: OnceLock<Level> = OnceLock::new();
static BUFFER: OnceLock<std::sync::Mutex<std::collections::VecDeque<String>>> = OnceLock::new();
const BUFFER_MAX: usize = 500;

/// Keep the last log lines in memory (for the embedded engine in the UI).
pub fn enable_buffer() {
    BUFFER.get_or_init(|| std::sync::Mutex::new(std::collections::VecDeque::new()));
}

/// The most recent `n` log lines, oldest first.
pub fn recent(n: usize) -> Vec<String> {
    BUFFER
        .get()
        .map(|b| {
            let b = b.lock().unwrap();
            b.iter().rev().take(n).rev().cloned().collect()
        })
        .unwrap_or_default()
}

fn level() -> Level {
    *LEVEL.get_or_init(|| {
        match std::env::var("SUBD_LOG")
            .unwrap_or_default()
            .to_ascii_lowercase()
            .as_str()
        {
            "error" => Level::Error,
            "warn" => Level::Warn,
            "debug" => Level::Debug,
            _ => Level::Info,
        }
    })
}

fn tag(l: Level) -> &'static str {
    match l {
        Level::Error => "error",
        Level::Warn => "warn",
        Level::Info => "info",
        Level::Debug => "debug",
    }
}

pub fn log(l: Level, msg: &str) {
    if l <= level() {
        let line = format!("[{}] {}", tag(l), msg);
        if let Some(buf) = BUFFER.get() {
            let mut b = buf.lock().unwrap();
            if b.len() >= BUFFER_MAX {
                b.pop_front();
            }
            b.push_back(line.clone());
        }
        println!("{line}");
    }
}

pub fn error(msg: &str) {
    log(Level::Error, msg)
}

pub fn warn(msg: &str) {
    log(Level::Warn, msg)
}

pub fn info(msg: &str) {
    log(Level::Info, msg)
}

pub fn debug(msg: &str) {
    log(Level::Debug, msg)
}

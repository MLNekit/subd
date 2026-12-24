//! Small filesystem helpers.

use std::io::Write;
use std::path::Path;

/// Write `data` to `path` atomically: a full write to a temp file, then rename.
/// A crash mid-write never leaves a half-written file behind.
///
/// The temp file is unique per process and call, is created with mode 600 on
/// unix (state files carry credentials), is flushed to disk before the rename,
/// and is removed when anything fails.
pub fn write_atomic(path: &Path, data: &[u8]) -> std::io::Result<()> {
    static SEQ: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);
    let name = path
        .file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_else(|| "state".into());
    let mut opts = std::fs::OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    // create_new, never reuse: after a crash a temp file may be left behind,
    // and a reused one (pid wrap) would keep its old mode - or be a planted
    // link. A collision just takes the next sequence number.
    let (mut f, tmp) = 'attempts: {
        for _ in 0..100 {
            let seq = SEQ.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            let tmp = path.with_file_name(format!(".{name}.{}.{seq}.tmp", std::process::id()));
            match opts.open(&tmp) {
                Ok(f) => break 'attempts (f, tmp),
                Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => continue,
                Err(e) => return Err(e),
            }
        }
        // someone keeps creating our temp names: fail instead of spinning
        return Err(std::io::Error::new(
            std::io::ErrorKind::AlreadyExists,
            format!("cannot create a temp file next to {}", path.display()),
        ));
    };
    let written = f.write_all(data).and_then(|()| f.sync_all());
    drop(f);
    let result = written.and_then(|()| std::fs::rename(&tmp, path));
    if result.is_err() {
        let _ = std::fs::remove_file(&tmp);
    }
    result
}

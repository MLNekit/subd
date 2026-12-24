//! One writer at a time: an exclusive OS lock on `<data_dir>/subd.lock`.
//!
//! The OS releases the lock when the process exits, so a crash never leaves a
//! stale lock behind (unlike a pid file). Readers (`serve`) do not lock.

use std::io::Write;
use std::path::Path;

/// Lock file name inside the data directory (not state: never backed up).
pub const LOCK_NAME: &str = "subd.lock";

/// Held for the duration of one state-mutating operation.
#[derive(Debug)]
pub struct DataLock(std::fs::File);

impl DataLock {
    fn open(data: &Path) -> Result<(std::path::PathBuf, std::fs::File), String> {
        std::fs::create_dir_all(data)
            .map_err(|e| format!("cannot create {}: {e}", data.display()))?;
        let path = data.join(LOCK_NAME);
        let file = std::fs::OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(false)
            .open(&path)
            .map_err(|e| format!("cannot open {}: {e}", path.display()))?;
        Ok((path, file))
    }

    fn attempt(data: &Path) -> Result<Self, Attempt> {
        let (path, file) = Self::open(data).map_err(Attempt::Io)?;
        match file.try_lock() {
            Ok(()) => {
                // diagnostics only: whose lock is it while it is held. On
                // Windows a locked file cannot even be read by another
                // process, so the pid hint only shows up on Unix - the lock
                // itself works on both.
                let _ = file.set_len(0);
                let _ = writeln!(&file, "pid {}", std::process::id());
                Ok(Self(file))
            }
            Err(std::fs::TryLockError::WouldBlock) => Err(Attempt::Busy(match pid_hint(&path) {
                Some(pid) => format!(
                    "another subd process (pid {pid}) is using {}",
                    data.display()
                ),
                None => format!("another subd process is using {}", data.display()),
            })),
            // a filesystem without lock support is not "another process"
            Err(std::fs::TryLockError::Error(e)) => {
                Err(Attempt::Io(format!("cannot lock {}: {e}", path.display())))
            }
        }
    }

    /// Take the lock or explain who holds it. Never blocks: a running sweep
    /// must not hang a rollback or a second daemon.
    pub fn acquire(data: &Path) -> Result<Self, String> {
        Self::attempt(data).map_err(Attempt::message)
    }

    /// [`acquire`] that waits up to `timeout` for a competing writer: a short
    /// backup or rollback should not cost a daemon a whole cycle. Filesystem
    /// errors are not retried.
    pub fn acquire_wait(data: &Path, timeout: std::time::Duration) -> Result<Self, String> {
        let deadline = std::time::Instant::now() + timeout;
        loop {
            match Self::attempt(data) {
                Ok(l) => return Ok(l),
                Err(Attempt::Io(m)) => return Err(m),
                Err(Attempt::Busy(m)) => {
                    if std::time::Instant::now() >= deadline {
                        return Err(m);
                    }
                    std::thread::sleep(std::time::Duration::from_millis(100));
                }
            }
        }
    }

    /// A reader lock: it excludes writers (a sweep, a rollback, a restore) but
    /// not other readers. A backup holds it so its snapshot cannot mix moments.
    pub fn acquire_shared(data: &Path) -> Result<Self, String> {
        let (path, file) = Self::open(data)?;
        match file.try_lock_shared() {
            Ok(()) => {
                // a pid left by a finished writer is not the holder: readers
                // cannot be identified, so report no pid at all
                let _ = file.set_len(0);
                Ok(Self(file))
            }
            Err(std::fs::TryLockError::WouldBlock) => {
                Err(format!("another subd process is using {}", data.display()))
            }
            Err(std::fs::TryLockError::Error(e)) => {
                Err(format!("cannot lock {}: {e}", path.display()))
            }
        }
    }
}

/// Why an acquisition failed: a competing process (worth retrying) or the
/// environment (not worth retrying).
enum Attempt {
    Busy(String),
    Io(String),
}

impl Attempt {
    fn message(self) -> String {
        match self {
            Attempt::Busy(m) | Attempt::Io(m) => m,
        }
    }
}

/// The pid the holder wrote, if it can be read: diagnostics only, never a
/// decision, and bounded so a garbage file cannot exhaust memory.
fn pid_hint(path: &Path) -> Option<String> {
    use std::io::Read;
    let mut s = String::new();
    std::fs::File::open(path)
        .ok()?
        .take(64)
        .read_to_string(&mut s)
        .ok()?;
    s.trim()
        .strip_prefix("pid ")
        .filter(|p| !p.is_empty() && p.chars().all(|c| c.is_ascii_digit()))
        .map(str::to_string)
}

impl Drop for DataLock {
    fn drop(&mut self) {
        // closing the file would release it too; explicit for clarity
        let _ = self.0.unlock();
    }
}

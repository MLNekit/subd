//! Backup and restore of the data directory: an offline copy of the state
//! (registry, pool, artifacts, artifact history) with a manifest, so a
//! restore can verify everything before it touches the data directory.

use serde::{Deserialize, Serialize};
use std::path::{Path, PathBuf};

/// Manifest file name inside a backup directory.
const MANIFEST: &str = "manifest.json";
/// Backups live here by default, under the data directory.
pub const BACKUPS_DIR: &str = "backups";
/// Format version of the manifest.
const VERSION: u32 = 1;
/// Upper bounds for a manifest read by `restore`: a hostile or corrupt backup
/// must not exhaust memory.
const MAX_MANIFEST: u64 = 16 * 1024 * 1024;
const MAX_FILES: usize = 10_000;

#[derive(Deserialize, Serialize)]
struct Manifest {
    version: u32,
    created: String,
    files: Vec<FileEntry>,
}

#[derive(Deserialize, Serialize)]
struct FileEntry {
    name: String,
    size: u64,
    fnv: String,
}

/// A plain file name: a manifest (or a backup made elsewhere) must not be
/// able to write outside the data directory. Windows drops a trailing dot or
/// space, so the name on disk would not be the one in the manifest, and device
/// names like `NUL` resolve to a device in every directory.
fn is_plain_name(n: &str) -> bool {
    !n.is_empty()
        && n != ".."
        && !n.starts_with('.')
        && !n.ends_with('.')
        && !n.ends_with(' ')
        && !n.contains(['/', '\\', ':'])
        && !crate::config::is_windows_device(n)
}

/// A file a backup may carry and a restore may write: persistent state, not a
/// probe config (credentials), an in-flight write or a nested manifest.
fn is_state_name(n: &str) -> bool {
    is_plain_name(n)
        && !n.starts_with("cfg_")
        && !n.ends_with(".tmp")
        && n != MANIFEST
        && n != crate::lock::LOCK_NAME
}

/// FNV-1a: a cheap corruption check, not a security hash.
fn fnv(data: &[u8]) -> String {
    let mut h: u64 = 0xcbf2_9ce4_8422_2325;
    for b in data {
        h ^= u64::from(*b);
        h = h.wrapping_mul(0x100_0000_01b3);
    }
    format!("{h:016x}")
}

/// Files of the data directory that are state: no probe configs (they carry
/// node credentials), no in-flight temp files, no nested backups.
fn state_files(data: &Path) -> Result<Vec<PathBuf>, String> {
    let rd = std::fs::read_dir(data).map_err(|e| format!("cannot read {}: {e}", data.display()))?;
    let mut files: Vec<PathBuf> = rd
        .flatten()
        .filter(|e| e.file_type().map(|t| t.is_file()).unwrap_or(false))
        .map(|e| e.path())
        .filter(|p| {
            // only what a restore would accept
            is_state_name(&p.file_name().unwrap_or_default().to_string_lossy())
        })
        .collect();
    files.sort();
    Ok(files)
}

/// Copy the state of `data` into a new timestamped directory under `target`
/// (default `<data>/backups`). Returns the backup directory.
pub fn create(data: &Path, target: Option<&Path>) -> Result<PathBuf, String> {
    create_at(data, target, &crate::check::now_iso())
}

/// [`create`] with an explicit stamp: two backups in the same second get a
/// numeric suffix instead of overwriting each other.
pub(crate) fn create_at(
    data: &Path,
    target: Option<&Path>,
    stamp: &str,
) -> Result<PathBuf, String> {
    if !data.is_dir() {
        return Err(format!("data_dir {} does not exist", data.display()));
    }
    let root = target
        .map(Path::to_path_buf)
        .unwrap_or_else(|| data.join(BACKUPS_DIR));
    std::fs::create_dir_all(&root).map_err(|e| format!("cannot create {}: {e}", root.display()))?;
    let base = format!("subd-backup-{}", stamp.replace(':', "-"));
    // create_dir is also the collision check: two backups in the same second
    // (or two concurrent processes) get a suffix instead of failing
    let mut n = 1;
    let dest = loop {
        let name = if n == 1 {
            base.clone()
        } else {
            format!("{base}-{n}")
        };
        let dest = root.join(name);
        match std::fs::create_dir(&dest) {
            Ok(()) => break dest,
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists && n < 100 => n += 1,
            Err(e) => return Err(format!("cannot create {}: {e}", dest.display())),
        }
    };
    let result = (|| {
        let mut entries = Vec::new();
        let files = state_files(data)?;
        // the same cap the reader enforces: a bigger backup could never be
        // restored (and would sit in the list as invalid forever)
        if files.len() > MAX_FILES {
            return Err(format!(
                "too many state files to back up ({} > {MAX_FILES})",
                files.len()
            ));
        }
        for src in files {
            // a lossy name could collide with another file or make the backup
            // unrestorable: a backup must be faithful, so refuse instead
            let Some(name) = src.file_name().and_then(|n| n.to_str()).map(str::to_string) else {
                return Err(format!(
                    "cannot back up {}: its name is not valid UTF-8",
                    src.display()
                ));
            };
            let body = match std::fs::read(&src) {
                Ok(body) => body,
                // a sweep may prune a history file between the listing and
                // the read: it is not state anymore, skip it
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => continue,
                Err(e) => return Err(format!("cannot read {}: {e}", src.display())),
            };
            let dst = dest.join(&name);
            crate::fsutil::write_atomic(&dst, &body)
                .map_err(|e| format!("cannot write {}: {e}", dst.display()))?;
            entries.push(FileEntry {
                name,
                size: body.len() as u64,
                fnv: fnv(&body),
            });
        }
        let manifest = Manifest {
            version: VERSION,
            created: stamp.to_string(),
            files: entries,
        };
        let body = serde_json::to_string_pretty(&manifest).unwrap();
        crate::fsutil::write_atomic(&dest.join(MANIFEST), body.as_bytes())
            .map_err(|e| format!("cannot write the manifest: {e}"))
    })();
    if let Err(e) = result {
        // the partial copy is ours, not the user's state
        let _ = std::fs::remove_dir_all(&dest);
        return Err(e);
    }
    Ok(dest)
}

/// A backup that does not mix moments: a shared data lock keeps writers out
/// while the files are copied. If a writer already holds the exclusive lock,
/// the copy is best-effort with a warning - a running service must not make a
/// backup fail.
pub fn snapshot(data: &Path, target: Option<&Path>) -> Result<PathBuf, String> {
    snapshot_report(data, target).map(|(path, _)| path)
}

/// Create a backup and, with `keep > 0`, prune the oldest ones afterwards.
/// Create and prune share one exclusive lock when it is free, so a concurrent
/// backup cannot prune the new snapshot; when the lock is busy the snapshot is
/// still taken and pruning waits for the next backup.
pub fn snapshot_keep(
    data: &Path,
    target: Option<&Path>,
    keep: usize,
) -> Result<(PathBuf, bool), String> {
    if !data.is_dir() {
        return Err(format!("data_dir {} does not exist", data.display()));
    }
    if keep > 0 {
        let root = target
            .map(Path::to_path_buf)
            .unwrap_or_else(|| data.join(BACKUPS_DIR));
        if let Ok(_lock) = crate::lock::DataLock::acquire(data) {
            let path = create(data, target)?;
            if let Err(e) = prune_backups(&root, keep, Some(&path)) {
                crate::logging::warn(&format!("cannot prune old backups: {e}"));
            }
            return Ok((path, true));
        }
        crate::logging::info(
            "backup: retention skipped, the data dir is locked (the next backup prunes)",
        );
    }
    snapshot_report(data, target)
}

/// The `-N` suffix of a backup created in an already used second (0 = none).
pub fn sequence(name: &str) -> u64 {
    name.rsplit_once('-')
        .and_then(|(_, n)| n.parse().ok())
        .unwrap_or(0)
}

/// Delete the oldest valid backups beyond `keep` from the backups directory
/// `root` (0 = keep everything). `protect` is never deleted (the backup that
/// was just created). Invalid or foreign directories are left alone: only
/// what a restore would accept counts and is removed.
pub fn prune_backups(root: &Path, keep: usize, protect: Option<&Path>) -> Result<usize, String> {
    if keep == 0 {
        return Ok(0);
    }
    let Ok(rd) = std::fs::read_dir(root) else {
        return Ok(0);
    };
    let mut valid: Vec<(String, u64, String, PathBuf)> = rd
        .flatten()
        .filter(|e| e.file_type().map(|t| t.is_dir()).unwrap_or(false))
        .filter_map(|e| {
            let s = summary(&e.path()).ok()?;
            // the recorded stamp orders backups, the numeric suffix orders
            // those made in the same second ("-10" must not sort before "-2").
            // entry_id also covers a non-UTF-8 name: it is still a valid copy.
            let id = entry_id(&e.file_name());
            Some((s.created, sequence(&id), id, e.path()))
        })
        .collect();
    valid.sort();
    let mut removed = 0;
    for (_, _, _, path) in valid.iter().rev().skip(keep) {
        if protect == Some(path.as_path()) {
            continue;
        }
        std::fs::remove_dir_all(path)
            .map_err(|e| format!("cannot delete {}: {e}", path.display()))?;
        removed += 1;
    }
    Ok(removed)
}

/// The name rules for anything under a backups directory: one plain
/// component. "." and ".." already fail file_name(); a colon is an ADS on
/// Windows and could address a different file than the one named; Windows
/// drops a trailing dot/space, so the name would not be the entry it names, and
/// device names resolve to a device in every directory.
fn check_name(name: &str) -> Result<(), String> {
    // one plain component everywhere; "." and ".." fail file_name()
    if name.is_empty()
        || std::path::Path::new(name)
            .file_name()
            .and_then(|n| n.to_str())
            != Some(name)
    {
        return Err(format!("bad backup name: {name}"));
    }
    // Win32 aliases and devices: a colon is an ADS, a trailing dot/space is
    // dropped, a device name resolves in every directory. On unix those are
    // ordinary names, and a listed entry must stay addressable.
    #[cfg(windows)]
    if name.contains(':')
        || name.ends_with('.')
        || name.ends_with(' ')
        || crate::config::is_windows_device(name)
    {
        return Err(format!("bad backup name: {name}"));
    }
    Ok(())
}

/// An ASCII-safe id for an entry name: the name itself, or `hex:` plus the
/// platform encoding when the name is not UTF-8 (JSON and the frontend need
/// text, and a lossy name could address a different entry).
pub(crate) fn entry_id(name: &std::ffi::OsStr) -> String {
    match name.to_str() {
        // a literal `hex:...` name is encoded too, or its id would decode to
        // something else
        Some(s) if !s.starts_with("hex:") => s.to_string(),
        _ => format!("hex:{}", hex_encode(name)),
    }
}

#[cfg(unix)]
fn hex_encode(s: &std::ffi::OsStr) -> String {
    use std::fmt::Write;
    use std::os::unix::ffi::OsStrExt;
    s.as_bytes().iter().fold(String::new(), |mut out, b| {
        let _ = write!(out, "{b:02x}");
        out
    })
}

#[cfg(windows)]
fn hex_encode(s: &std::ffi::OsStr) -> String {
    use std::fmt::Write;
    use std::os::windows::ffi::OsStrExt;
    s.encode_wide().fold(String::new(), |mut out, u| {
        let _ = write!(out, "{u:04x}");
        out
    })
}

#[cfg(unix)]
fn hex_decode(h: &str) -> Option<std::ffi::OsString> {
    use std::os::unix::ffi::OsStringExt;
    if !h.len().is_multiple_of(2) {
        return None;
    }
    let mut bytes = Vec::with_capacity(h.len() / 2);
    for i in (0..h.len()).step_by(2) {
        bytes.push(u8::from_str_radix(&h[i..i + 2], 16).ok()?);
    }
    Some(std::ffi::OsString::from_vec(bytes))
}

#[cfg(windows)]
fn hex_decode(h: &str) -> Option<std::ffi::OsString> {
    use std::os::windows::ffi::OsStringExt;
    if !h.len().is_multiple_of(4) {
        return None;
    }
    let mut wide = Vec::with_capacity(h.len() / 4);
    for i in (0..h.len()).step_by(4) {
        wide.push(u16::from_str_radix(&h[i..i + 4], 16).ok()?);
    }
    Some(std::ffi::OsString::from_wide(&wide))
}

/// The single file-name component an id addresses. A decoded `hex:` id is
/// untrusted, so it must still be one plain component.
pub(crate) fn name_of(id: &str) -> Result<std::ffi::OsString, String> {
    match id.strip_prefix("hex:") {
        Some(h) => {
            // before slicing: non-hex input must not split a UTF-8 character
            if !h.bytes().all(|b| b.is_ascii_hexdigit()) {
                return Err(format!("bad backup id: {id}"));
            }
            let os = hex_decode(h).ok_or_else(|| format!("bad backup id: {id}"))?;
            if os.is_empty() || std::path::Path::new(&os).file_name() != Some(os.as_os_str()) {
                return Err(format!("bad backup id: {id}"));
            }
            match os.to_str() {
                Some(s) => check_name(s)?,
                None => {
                    // a non-UTF-8 name must not alias another entry on Windows
                    #[cfg(windows)]
                    {
                        use std::os::windows::ffi::OsStrExt;
                        let wide: Vec<u16> = os.encode_wide().collect();
                        let aliased = wide.contains(&u16::from(b':'))
                            || wide
                                .last()
                                .is_some_and(|u| *u == u16::from(b'.') || *u == u16::from(b' '))
                            || crate::config::is_windows_device(&os.to_string_lossy());
                        if aliased {
                            return Err(format!("bad backup name: {}", os.to_string_lossy()));
                        }
                    }
                }
            }
            Ok(os)
        }
        None => {
            check_name(id)?;
            Ok(id.into())
        }
    }
}

/// Resolve one backup name (or `hex:` id) under the backups directory `root`,
/// refusing anything that would escape it. Canonicalize also resolves
/// junctions, device names and trailing dots, so a reparse point inside
/// backups cannot point outside.
pub fn resolve(root: &Path, id: &str) -> Result<PathBuf, String> {
    let name = name_of(id)?;
    let raw = root.join(&name);
    let meta =
        std::fs::symlink_metadata(&raw).map_err(|e| format!("cannot read backup {id}: {e}"))?;
    // a junction/symlink could point at anything: only real directories count
    if meta.file_type().is_symlink() {
        return Err(format!("backup {id} is a link, not a directory"));
    }
    let root = std::fs::canonicalize(root).map_err(|e| format!("cannot read backups: {e}"))?;
    let target =
        std::fs::canonicalize(&raw).map_err(|e| format!("cannot read backup {id}: {e}"))?;
    if !target.starts_with(&root) || target == root {
        return Err(format!("backup {id} is outside the backups dir"));
    }
    Ok(target)
}

/// Delete one entry: a backup directory (same containment rules as a restore)
/// or a link, which is removed itself - never its target. It is not
/// coordinated with a concurrent restore: the restore verifies every file
/// before it writes, so the worst case is a failed restore, never corrupt
/// state.
pub fn remove(root: &Path, id: &str) -> Result<String, String> {
    let name = name_of(id)?;
    // display the path as the user wrote it, not the verbatim canonical one
    let shown = root.join(&name);
    let meta =
        std::fs::symlink_metadata(&shown).map_err(|e| format!("cannot read backup {id}: {e}"))?;
    if meta.file_type().is_symlink() {
        remove_link(&shown).map_err(|e| format!("cannot delete {}: {e}", shown.display()))?;
        return Ok(format!("deleted link {}", shown.display()));
    }
    let target = resolve(root, id)?;
    std::fs::remove_dir_all(&target)
        .map_err(|e| format!("cannot delete {}: {e}", shown.display()))?;
    Ok(format!("deleted {}", shown.display()))
}

// The link itself is removed, never the target. Both calls act on the entry,
// never on what it points at: a directory junction (or a dir symlink) needs
// remove_dir, a file symlink remove_file. No metadata lookup first - it would
// follow the link and could hang on an unreachable target.
fn remove_link(path: &Path) -> std::io::Result<()> {
    std::fs::remove_dir(path).or_else(|_| std::fs::remove_file(path))
}

/// [`snapshot`], also reporting whether the copy ran under the shared lock
/// (`false` = a writer was active, so the snapshot is best effort).
pub fn snapshot_report(data: &Path, target: Option<&Path>) -> Result<(PathBuf, bool), String> {
    if !data.is_dir() {
        return Err(format!("data_dir {} does not exist", data.display()));
    }
    match crate::lock::DataLock::acquire_shared(data) {
        Ok(_lock) => create(data, target).map(|p| (p, true)),
        Err(e) => {
            crate::logging::warn(&format!(
                "backup without a lock ({e}): the copy may mix moments"
            ));
            create(data, target).map(|p| (p, false))
        }
    }
}

/// Read and structurally validate a manifest: bounded size, known version,
/// plain unique state names. A hostile manifest is rejected here, before any
/// content is read.
fn read_manifest(from: &Path) -> Result<Manifest, String> {
    use std::io::Read;
    let manifest_path = from.join(MANIFEST);
    // Judge the path before opening it: a FIFO would block the open forever
    // and a link to a device would read endlessly. Then read at most the
    // limit + 1, so a file that grew after the check is still bounded.
    let meta = std::fs::symlink_metadata(&manifest_path)
        .map_err(|e| format!("cannot read {}: {e}", manifest_path.display()))?;
    if !meta.file_type().is_file() {
        return Err(format!("{} is not a regular file", manifest_path.display()));
    }
    if meta.len() > MAX_MANIFEST {
        return Err(format!("manifest is too large ({} bytes)", meta.len()));
    }
    let mut raw = String::new();
    std::fs::File::open(&manifest_path)
        .map_err(|e| format!("cannot read {}: {e}", manifest_path.display()))?
        .take(MAX_MANIFEST + 1)
        .read_to_string(&mut raw)
        .map_err(|e| format!("cannot read {}: {e}", manifest_path.display()))?;
    if raw.len() as u64 > MAX_MANIFEST {
        return Err(format!("manifest is too large ({} bytes)", raw.len()));
    }
    let manifest: Manifest =
        serde_json::from_str(&raw).map_err(|e| format!("bad manifest: {e}"))?;
    if manifest.version != VERSION {
        return Err(format!("unsupported backup version {}", manifest.version));
    }
    if manifest.files.len() > MAX_FILES {
        return Err(format!(
            "manifest lists too many files ({})",
            manifest.files.len()
        ));
    }
    let mut seen = std::collections::HashSet::new();
    for f in &manifest.files {
        if !is_plain_name(&f.name) {
            return Err(format!("unsafe file name in manifest: {}", f.name));
        }
        if !is_state_name(&f.name) {
            return Err(format!("not a state file in manifest: {}", f.name));
        }
        if !seen.insert(f.name.as_str()) {
            return Err(format!("duplicate file in manifest: {}", f.name));
        }
    }
    Ok(manifest)
}

/// A backup directory that passed the cheap checks of a listing.
#[derive(Debug, Clone)]
pub struct Summary {
    pub created: String,
    pub files: usize,
    pub bytes: u64,
}

/// One entry of a backups directory listing.
#[derive(Debug)]
pub struct Entry {
    /// ASCII-safe id to address it: the name, or `hex:<platform encoding>`
    /// when the name is not UTF-8.
    pub id: String,
    /// Human-readable name (lossy for a non-UTF-8 one).
    pub name: String,
    /// `None` when the directory is not a restorable backup.
    pub summary: Option<Summary>,
    /// A junction/symlink: never restorable, but it can be deleted itself.
    pub link: bool,
}

/// List the backups under `root`, newest first. Invalid directories are
/// included (`summary: None`): the user has to see them to clean them up. A
/// missing root is an empty list; any other read error is reported (it must
/// not look like "no backups").
pub fn list(root: &Path) -> Result<Vec<Entry>, String> {
    let rd = match std::fs::read_dir(root) {
        Ok(rd) => rd,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(Vec::new()),
        Err(e) => return Err(format!("cannot read {}: {e}", root.display())),
    };
    let mut entries: Vec<Entry> = rd
        .flatten()
        .filter(|e| {
            e.file_type()
                .map(|t| t.is_dir() || t.is_symlink())
                .unwrap_or(false)
        })
        .map(|e| {
            let raw = e.file_name();
            let link = e.file_type().map(|t| t.is_symlink()).unwrap_or(false);
            Entry {
                // a link is never a restorable backup, but it must be visible
                summary: if link { None } else { summary(&e.path()).ok() },
                link,
                id: entry_id(&raw),
                name: raw.to_string_lossy().to_string(),
            }
        })
        .collect();
    // newest first: the recorded stamp orders backups, the numeric suffix
    // orders those made in the same second ("-10" is newer than "-2")
    entries.sort_by(|a, b| {
        let key = |e: &Entry| {
            (
                e.summary
                    .as_ref()
                    .map(|s| s.created.clone())
                    .unwrap_or_default(),
                sequence(&e.name),
            )
        };
        key(b).cmp(&key(a))
    });
    Ok(entries)
}

/// Cheap validity check for a listing: the manifest is valid and every file it
/// names exists with the recorded size. Hashes are checked on restore.
pub fn summary(from: &Path) -> Result<Summary, String> {
    let m = read_manifest(from)?;
    let mut bytes = 0u64;
    for f in &m.files {
        let len = std::fs::metadata(from.join(&f.name))
            .map_err(|e| format!("backup is incomplete, {}: {e}", f.name))?
            .len();
        if len != f.size {
            return Err(format!("backup is corrupt: {}", f.name));
        }
        bytes = bytes.saturating_add(f.size);
    }
    Ok(Summary {
        created: m.created,
        files: m.files.len(),
        bytes,
    })
}

/// Restore a backup into `data`. The current state is backed up first, so a
/// restore can itself be undone. Only files listed in a verified manifest are
/// written; files that exist only in the current state are left alone. Stop
/// the service first: a running sweep would overwrite the restored state.
pub fn restore(data: &Path, from: &Path) -> Result<String, String> {
    restore_keep(data, from, 0)
}

/// [`restore`] with the backup retention of the config: the pre-restore copy
/// counts like any other backup instead of piling up forever.
pub fn restore_keep(data: &Path, from: &Path, keep: usize) -> Result<String, String> {
    // Hold the data lock across verification and writes: a concurrent prune
    // must not delete the source while it is read, and a sweep must not
    // overwrite the restored state. (acquire also creates the data directory;
    // nothing is written before every file is verified)
    let _lock = crate::lock::DataLock::acquire(data)?;
    use std::io::Read;
    // All bodies are verified before the first write, so they are held in
    // memory. The manifest is untrusted and a sparse file matches any claimed
    // size for free: without a budget a hostile manifest could ask for a TiB.
    const MAX_RESTORE_BYTES: u64 = 1 << 30;
    let manifest = read_manifest(from)?;
    let mut bodies: Vec<(String, Vec<u8>)> = Vec::new();
    let mut total = 0u64;
    for f in &manifest.files {
        total = total.saturating_add(f.size);
        if total > MAX_RESTORE_BYTES {
            return Err(format!(
                "backup is too large to restore (more than {MAX_RESTORE_BYTES} bytes of state)"
            ));
        }
        // The manifest is bounded, the file it names is not: a device or FIFO
        // would block the read forever and a file that grew would be loaded
        // whole before the size check below. Only a regular file of exactly
        // the recorded size is read, and never more than that size.
        let meta = std::fs::symlink_metadata(from.join(&f.name))
            .map_err(|e| format!("backup is incomplete, {}: {e}", f.name))?;
        if !meta.file_type().is_file() || meta.len() != f.size {
            return Err(format!("backup is corrupt: {}", f.name));
        }
        let file = std::fs::File::open(from.join(&f.name))
            .map_err(|e| format!("backup is incomplete, {}: {e}", f.name))?;
        let mut body = Vec::new();
        file.take(f.size.saturating_add(1))
            .read_to_end(&mut body)
            .map_err(|e| format!("cannot read {}: {e}", f.name))?;
        if body.len() as u64 != f.size || fnv(&body) != f.fnv {
            return Err(format!("backup is corrupt: {}", f.name));
        }
        bodies.push((f.name.clone(), body));
    }
    let prev = create(data, None)?;
    if keep > 0
        && let Err(e) = prune_backups(&data.join(BACKUPS_DIR), keep, Some(&prev))
    {
        // the restore itself is fine: only the retention failed
        crate::logging::warn(&format!("cannot prune backups: {e}"));
    }
    for (name, body) in &bodies {
        let dst = data.join(name);
        // a failure mid-way leaves a mixed state: name the backup that has it
        crate::fsutil::write_atomic(&dst, body).map_err(|e| {
            format!(
                "cannot write {}: {e} (previous state: {})",
                dst.display(),
                prev.display()
            )
        })?;
    }
    Ok(format!(
        "restored {} file(s) from {} into {} (previous state: {})",
        bodies.len(),
        from.display(),
        data.display(),
        prev.display()
    ))
}

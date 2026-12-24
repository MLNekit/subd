//! The command line as a user sees it: argument parsing, exit codes and the
//! backup commands, run as a real process.

use std::path::PathBuf;
use std::process::Command;

fn subd() -> Command {
    Command::new(env!("CARGO_BIN_EXE_subd"))
}

/// Accept one connection with a deadline: a regression must fail the test,
/// not hang the suite.
fn accept_within(l: &std::net::TcpListener) -> Option<std::net::TcpStream> {
    l.set_nonblocking(true).unwrap();
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(5);
    while std::time::Instant::now() < deadline {
        if let Ok((s, _)) = l.accept() {
            s.set_nonblocking(false).unwrap();
            return Some(s);
        }
        std::thread::sleep(std::time::Duration::from_millis(10));
    }
    None
}

/// A scratch directory removed when the test ends (also on failure).
struct Scratch(PathBuf);

impl std::ops::Deref for Scratch {
    type Target = PathBuf;
    fn deref(&self) -> &PathBuf {
        &self.0
    }
}

impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

/// Kills and reaps the child when the test panics or ends, so a failed
/// assertion never leaves a `subd` running whose data dir is deleted.
#[cfg(unix)]
struct KillOnDrop(std::process::Child);

#[cfg(unix)]
impl Drop for KillOnDrop {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

fn scratch(name: &str) -> Scratch {
    // the pid keeps two concurrent test runs from deleting each other's dir
    let dir = std::env::temp_dir().join(format!("{name}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    Scratch(dir)
}

#[test]
fn cli_backups_list_and_delete() {
    let dir = scratch("subd_cli_backups");
    let data = dir.join("data");
    std::fs::create_dir_all(&data).unwrap();
    std::fs::write(data.join("registry.json"), "{}").unwrap();
    let cfg = dir.join("config.json");
    std::fs::write(
        &cfg,
        format!(
            r#"{{"sources":[],"data_dir":"{}"}}"#,
            data.to_string_lossy().replace('\\', "/")
        ),
    )
    .unwrap();
    let target = dir.join("bk");
    let out = subd()
        .arg("backup")
        .arg(&cfg)
        .arg(&target)
        .output()
        .unwrap();
    assert!(out.status.success(), "{out:?}");
    let name = std::fs::read_dir(&target)
        .unwrap()
        .flatten()
        .next()
        .unwrap()
        .file_name()
        .to_string_lossy()
        .to_string();

    // an explicit dir needs no readable config
    let out = subd()
        .arg("backups")
        .arg(dir.join("missing.json"))
        .arg(&target)
        .output()
        .unwrap();
    assert!(out.status.success(), "{out:?}");
    let text = String::from_utf8_lossy(&out.stdout);
    assert!(text.contains(&name), "{text}");

    let out = subd()
        .args(["backup-rm", &name])
        .arg(&cfg)
        .arg(&target)
        .output()
        .unwrap();
    assert!(out.status.success(), "{out:?}");
    assert!(!target.join(&name).exists());
    // the second delete fails
    let out = subd()
        .args(["backup-rm", &name])
        .arg(&cfg)
        .arg(&target)
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(1), "{out:?}");
}

#[test]
fn cli_validate_reports_problems_and_ok() {
    let dir = scratch("subd_cli_validate");
    let data = dir.join("data");
    std::fs::create_dir_all(&data).unwrap();
    let data_arg = data.to_string_lossy().replace('\\', "/");
    let cfg = dir.join("config.json");
    // a real problem: no sources
    std::fs::write(&cfg, format!(r#"{{"sources":[],"data_dir":"{data_arg}"}}"#)).unwrap();
    let out = subd().arg("validate").arg(&cfg).output().unwrap();
    assert_eq!(out.status.code(), Some(1), "{out:?}");
    let text = String::from_utf8_lossy(&out.stdout);
    assert!(text.contains("problem:"), "{text}");
    assert!(text.contains("sources: empty list"), "{text}");
    // a complete config is OK
    std::fs::write(
        &cfg,
        format!(
            r#"{{"sources":[{{"name":"s","url":"https://example.com/sub"}}],"data_dir":"{data_arg}","listen":"127.0.0.1:18081","collection":"main"}}"#
        ),
    )
    .unwrap();
    let out = subd().arg("validate").arg(&cfg).output().unwrap();
    assert_eq!(out.status.code(), Some(0), "{out:?}");
    assert!(
        String::from_utf8_lossy(&out.stdout).contains("result:      OK"),
        "{out:?}"
    );
    // an empty baseline URL can never work
    std::fs::write(
        &cfg,
        format!(
            r#"{{"sources":[{{"name":"s","url":"https://example.com/sub"}}],"data_dir":"{data_arg}","test":{{"check_url":""}}}}"#
        ),
    )
    .unwrap();
    let out = subd().arg("validate").arg(&cfg).output().unwrap();
    assert_eq!(out.status.code(), Some(1), "{out:?}");
    assert!(
        String::from_utf8_lossy(&out.stdout).contains("test.check_url: empty"),
        "{out:?}"
    );
    // a typo'd key is reported, not silently ignored
    std::fs::write(
        &cfg,
        format!(
            r#"{{"sources":[{{"name":"s","url":"https://example.com/sub"}}],"data_dir":"{data_arg}","token_fil":"token"}}"#
        ),
    )
    .unwrap();
    let out = subd().arg("validate").arg(&cfg).output().unwrap();
    assert_eq!(out.status.code(), Some(1), "{out:?}");
    let text = String::from_utf8_lossy(&out.stdout);
    assert!(text.contains("unknown config key: token_fil"), "{text}");
    // the loader warns too (every command sees it, not only validate)
    assert!(text.contains("unknown key(s) ignored: token_fil"), "{text}");
    // a missing config is a clean error, not a panic
    let out = subd()
        .arg("validate")
        .arg(dir.join("missing.json"))
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(1), "{out:?}");
    assert!(String::from_utf8_lossy(&out.stderr).contains("error:"));
}

#[test]
fn cli_restore_brings_a_backup_back() {
    let dir = scratch("subd_cli_restore");
    let data = dir.join("data");
    std::fs::create_dir_all(&data).unwrap();
    std::fs::write(
        data.join("main.json"),
        r#"[{"type":"vless","server":"old.com","port":443}]"#,
    )
    .unwrap();
    let cfg = dir.join("config.json");
    std::fs::write(
        &cfg,
        format!(
            r#"{{"sources":[],"data_dir":"{}"}}"#,
            data.to_string_lossy().replace('\\', "/")
        ),
    )
    .unwrap();
    let target = dir.join("bk");
    let out = subd()
        .arg("backup")
        .arg(&cfg)
        .arg(&target)
        .output()
        .unwrap();
    assert!(out.status.success(), "{out:?}");
    let b = std::fs::read_dir(&target)
        .unwrap()
        .flatten()
        .next()
        .unwrap()
        .path();
    // change the state, then restore the backup
    std::fs::write(data.join("main.json"), "changed").unwrap();
    let out = subd().arg("restore").arg(&b).arg(&cfg).output().unwrap();
    assert!(out.status.success(), "{out:?}");
    assert!(
        std::fs::read_to_string(data.join("main.json"))
            .unwrap()
            .contains("old.com")
    );
    // the replaced state was kept before the restore
    let kept = std::fs::read_dir(data.join("backups"))
        .unwrap()
        .flatten()
        .next()
        .unwrap()
        .path();
    assert_eq!(
        std::fs::read_to_string(kept.join("main.json")).unwrap(),
        "changed"
    );
}

#[test]
fn cli_help_and_version_aliases() {
    for flag in ["--help", "-h", "help"] {
        let out = subd().arg(flag).output().unwrap();
        assert!(out.status.success(), "{flag}: {out:?}");
        let text = String::from_utf8_lossy(&out.stdout);
        assert!(
            text.contains("usage: subd <command> [config]"),
            "{flag}: {text}"
        );
        assert!(text.contains("backups"), "{flag}: {text}");
    }
    for flag in ["--version", "-V", "version"] {
        let out = subd().arg(flag).output().unwrap();
        assert!(out.status.success(), "{flag}: {out:?}");
        assert!(
            String::from_utf8_lossy(&out.stdout).starts_with("subd "),
            "{flag}: {out:?}"
        );
    }
}

#[test]
fn cli_backup_uses_the_default_root() {
    let dir = scratch("subd_cli_backup_default");
    let data = dir.join("data");
    std::fs::create_dir_all(&data).unwrap();
    std::fs::write(data.join("registry.json"), "{}").unwrap();
    let data_arg = data.to_string_lossy().replace('\\', "/");
    let cfg = dir.join("config.json");
    std::fs::write(&cfg, format!(r#"{{"sources":[],"data_dir":"{data_arg}"}}"#)).unwrap();
    // no [dir]: the backup goes to <data>/backups
    let out = subd().arg("backup").arg(&cfg).output().unwrap();
    assert!(out.status.success(), "{out:?}");
    let root = data.join("backups");
    let name = std::fs::read_dir(&root)
        .unwrap()
        .flatten()
        .next()
        .unwrap()
        .file_name()
        .to_string_lossy()
        .to_string();
    // listed and deleted from the config alone
    let out = subd().arg("backups").arg(&cfg).output().unwrap();
    assert!(out.status.success(), "{out:?}");
    assert!(String::from_utf8_lossy(&out.stdout).contains(&name));
    let out = subd()
        .arg("backup-rm")
        .arg(&name)
        .arg(&cfg)
        .output()
        .unwrap();
    assert!(out.status.success(), "{out:?}");
    assert!(!root.join(&name).exists());
    // a missing data dir is an error, not an empty backup
    let missing = dir.join("missing");
    std::fs::write(
        &cfg,
        format!(
            r#"{{"sources":[],"data_dir":"{}"}}"#,
            missing.to_string_lossy().replace('\\', "/")
        ),
    )
    .unwrap();
    let out = subd().arg("backup").arg(&cfg).output().unwrap();
    assert_eq!(out.status.code(), Some(1), "{out:?}");
    assert!(
        String::from_utf8_lossy(&out.stderr).contains("does not exist"),
        "{out:?}"
    );
    // the failure must not create the data dir (or a lock inside it)
    assert!(!missing.exists(), "a failed backup created the data dir");
}

#[test]
fn cli_restore_reports_a_broken_backup() {
    let dir = scratch("subd_cli_restore_bad");
    let data = dir.join("data");
    std::fs::create_dir_all(&data).unwrap();
    std::fs::write(data.join("main.json"), "keep").unwrap();
    let cfg = dir.join("config.json");
    std::fs::write(
        &cfg,
        format!(
            r#"{{"sources":[],"data_dir":"{}"}}"#,
            data.to_string_lossy().replace('\\', "/")
        ),
    )
    .unwrap();
    let target = dir.join("bk");
    let out = subd()
        .arg("backup")
        .arg(&cfg)
        .arg(&target)
        .output()
        .unwrap();
    assert!(out.status.success(), "{out:?}");
    let b = std::fs::read_dir(&target)
        .unwrap()
        .flatten()
        .next()
        .unwrap()
        .path();
    // corrupt the backed-up file: the hash no longer matches
    let name = std::fs::read_dir(&b)
        .unwrap()
        .flatten()
        .map(|e| e.file_name().to_string_lossy().to_string())
        .find(|n| n != "manifest.json")
        .unwrap();
    // same size as "keep": only the hash check can notice
    std::fs::write(b.join(&name), "gone").unwrap();
    let out = subd().arg("restore").arg(&b).arg(&cfg).output().unwrap();
    assert_eq!(out.status.code(), Some(1), "{out:?}");
    assert!(
        String::from_utf8_lossy(&out.stderr).contains("error:"),
        "{out:?}"
    );
    // nothing was written and no pre-restore copy was made
    assert_eq!(
        std::fs::read_to_string(data.join("main.json")).unwrap(),
        "keep"
    );
    assert!(!data.join("backups").exists());
}

#[test]
fn cli_export_from_file_and_stdin() {
    use std::io::Write;
    let dir = scratch("subd_cli_export");
    let art = dir.join("artifact.json");
    let body = r#"[{"type":"vless","server":"h.com","port":443,"uuid":"u","tls":true,"name":"n"}]"#;
    std::fs::write(&art, body).unwrap();
    // file input
    let out = subd().args(["export", "clash"]).arg(&art).output().unwrap();
    assert!(out.status.success(), "{out:?}");
    let text = String::from_utf8_lossy(&out.stdout);
    assert!(text.contains("proxies:"), "{text}");
    assert!(text.contains("h.com"), "{text}");
    // stdin input
    let mut child = subd()
        .args(["export", "b64", "-"])
        .stdin(std::process::Stdio::piped())
        .stdout(std::process::Stdio::piped())
        .spawn()
        .unwrap();
    child
        .stdin
        .take()
        .unwrap()
        .write_all(body.as_bytes())
        .unwrap();
    let out = child.wait_with_output().unwrap();
    assert!(out.status.success(), "{out:?}");
    assert!(!String::from_utf8_lossy(&out.stdout).trim().is_empty());
    // an unknown format fails before stdin is read: keep stdin open and require
    // an exit (a reader would block until this test's timeout)
    let mut child = subd()
        .args(["export", "nope", "-"])
        .stdin(std::process::Stdio::piped())
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::piped())
        .spawn()
        .unwrap();
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(15);
    let status = loop {
        if let Some(st) = child.try_wait().unwrap() {
            break st;
        }
        if std::time::Instant::now() > deadline {
            child.kill().unwrap();
            panic!("export waited for stdin before validating the format");
        }
        std::thread::sleep(std::time::Duration::from_millis(20));
    };
    // a bad argument is a usage error like an unknown command
    assert_eq!(status.code(), Some(2));
    drop(child.stdin.take());
}

#[test]
fn cli_rollback_reports_bad_arguments() {
    let dir = scratch("subd_cli_rollback");
    let data = dir.join("data");
    std::fs::create_dir_all(&data).unwrap();
    let cfg = dir.join("config.json");
    std::fs::write(
        &cfg,
        format!(
            r#"{{"sources":[],"collection":"main","data_dir":"{}"}}"#,
            data.to_string_lossy().replace('\\', "/")
        ),
    )
    .unwrap();
    // no such stamp
    let out = subd()
        .args(["rollback", "main", "1999-01-01T00-00-00Z"])
        .arg(&cfg)
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(1), "{out:?}");
    assert!(
        String::from_utf8_lossy(&out.stderr).contains("no history"),
        "{out:?}"
    );
    // collection not in the config: the membership check, not just "no history"
    let out = subd()
        .args(["rollback", "nope", "1999-01-01T00-00-00Z"])
        .arg(&cfg)
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(1), "{out:?}");
    assert!(
        String::from_utf8_lossy(&out.stderr).contains("is not in the config"),
        "{out:?}"
    );
    // a missing config is a clean error, not a panic
    let out = subd()
        .args(["rollback", "main", "x"])
        .arg(dir.join("missing.json"))
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(1), "{out:?}");
    assert!(String::from_utf8_lossy(&out.stderr).contains("error:"));
    // missing arguments are a usage error (2), checked before the config read
    let out = subd().arg("rollback").output().unwrap();
    assert_eq!(out.status.code(), Some(2), "{out:?}");
}

#[test]
fn cli_status_history_and_bench() {
    let dir = scratch("subd_cli_status");
    let data = dir.join("data");
    std::fs::create_dir_all(&data).unwrap();
    let node = r#"[{"type":"vless","server":"a.com","port":443,"uuid":"u","tls":true,"name":"n"}]"#;
    std::fs::write(data.join("main.json"), node).unwrap();
    std::fs::write(data.join("main.2026-12-21T00-00-00Z.json"), "[]").unwrap();
    std::fs::write(data.join("report.json"), r#"{"pool":1,"up":1,"tested":1}"#).unwrap();
    std::fs::write(data.join("registry.json"), "{}").unwrap();
    std::fs::write(data.join("pool.json"), node).unwrap();
    let cfg = dir.join("config.json");
    std::fs::write(
        &cfg,
        format!(
            r#"{{"sources":[],"collection":"main","data_dir":"{}"}}"#,
            data.to_string_lossy().replace('\\', "/")
        ),
    )
    .unwrap();

    let out = subd().arg("status").arg(&cfg).output().unwrap();
    assert!(out.status.success(), "{out:?}");
    let text = String::from_utf8_lossy(&out.stdout);
    for want in [
        "collections: main\n",
        "last sweep:",
        "\"pool\": 1,",
        "registry: 0 nodes",
        "artifact main:",
        "token:    not configured",
    ] {
        assert!(text.contains(want), "missing {want}: {text}");
    }
    // the registry parsed and the artifact was read, not a fallback line
    assert!(!text.contains("UNREADABLE"), "{text}");
    assert!(!text.contains("missing"), "{text}");
    assert!(text.contains(&format!("({} bytes)", node.len())), "{text}");

    let out = subd().arg("history").arg(&cfg).output().unwrap();
    assert!(out.status.success(), "{out:?}");
    let text = String::from_utf8_lossy(&out.stdout);
    assert!(text.contains("main: 1 history file(s)"), "{text}");
    assert!(text.contains("2026-12-21T00-00-00Z"), "{text}");

    let out = subd().arg("bench").arg(&cfg).output().unwrap();
    assert!(out.status.success(), "{out:?}");
    let text = String::from_utf8_lossy(&out.stdout);
    assert!(text.contains("parse"), "{text}");
    assert!(
        text.contains("1 links") && text.contains("ms/iter"),
        "{text}"
    );

    // the registry view (empty registry here)
    let out = subd().arg("nodes").arg(&cfg).output().unwrap();
    assert!(out.status.success(), "{out:?}");
    assert!(
        String::from_utf8_lossy(&out.stdout).contains("registry: 0 node(s)"),
        "{out:?}"
    );
    // --limit parsing on a registry with two entries
    std::fs::write(
        data.join("registry.json"),
        r#"{"a@h1.com:1":{"wins":3,"proxy":{"type":"vless","server":"h1.com","port":1,"uuid":"u"}},
            "b@h2.com:2":{"wins":2,"proxy":{"type":"vless","server":"h2.com","port":2,"uuid":"u"}}}"#,
    )
    .unwrap();
    let out = subd()
        .arg("nodes")
        .arg(&cfg)
        .args(["--limit", "1"])
        .output()
        .unwrap();
    assert!(out.status.success(), "{out:?}");
    let text = String::from_utf8_lossy(&out.stdout);
    assert!(text.contains("2 node(s)"), "{text}");
    assert!(text.contains("... 1 more"), "{text}");
    // a missing value is a usage error, not a silent default
    let out = subd().arg("nodes").arg("--limit").output().unwrap();
    assert_eq!(out.status.code(), Some(2), "{out:?}");
}

#[test]
fn cli_status_reports_missing_state() {
    let dir = scratch("subd_cli_status_bad");
    let data = dir.join("data");
    std::fs::create_dir_all(&data).unwrap();
    // a corrupt registry must be reported, not silently replaced
    std::fs::write(data.join("registry.json"), "not json").unwrap();
    let cfg = dir.join("config.json");
    std::fs::write(
        &cfg,
        format!(
            r#"{{"sources":[],"collection":"main","data_dir":"{}"}}"#,
            data.to_string_lossy().replace('\\', "/")
        ),
    )
    .unwrap();

    let out = subd().arg("status").arg(&cfg).output().unwrap();
    assert!(out.status.success(), "{out:?}");
    let text = String::from_utf8_lossy(&out.stdout);
    assert!(
        text.contains("registry: UNREADABLE - corrupt registry"),
        "{text}"
    );
    assert!(text.contains("last sweep: no report yet"), "{text}");
    assert!(
        text.lines()
            .any(|l| l.starts_with("artifact main:") && l.trim_end().ends_with("missing")),
        "{text}"
    );

    let out = subd().arg("history").arg(&cfg).output().unwrap();
    assert!(out.status.success(), "{out:?}");
    assert!(
        String::from_utf8_lossy(&out.stdout).contains("main: 0 history file(s)"),
        "{out:?}"
    );

    // bench without a pool explains instead of failing
    let out = subd().arg("bench").arg(&cfg).output().unwrap();
    assert!(out.status.success(), "{out:?}");
    assert!(
        String::from_utf8_lossy(&out.stdout).contains("no pool at"),
        "{out:?}"
    );
}

#[test]
fn cli_status_and_history_show_the_rest() {
    let dir = scratch("subd_cli_status_more");
    let data = dir.join("data");
    std::fs::create_dir_all(&data).unwrap();
    std::fs::write(data.join("registry.json"), "{}").unwrap();
    std::fs::write(data.join("registry.json.bak"), "{}\n").unwrap();
    std::fs::write(
        data.join("sources.json"),
        r#"{"pool_unique":2,"sources":[{"name":"ok-src","parsed":3,"unique":2,"failed":false},{"name":"bad-src","parsed":0,"unique":0,"failed":true}]}"#,
    )
    .unwrap();
    for col in ["a", "b"] {
        std::fs::write(data.join(format!("{col}.json")), "[]").unwrap();
    }
    // 12 history files for "a": 10 listed, then "... 2 older"
    for i in 0..12 {
        std::fs::write(
            data.join(format!("a.2026-12-{:02}T00-00-00Z.json", i + 1)),
            "[]",
        )
        .unwrap();
    }
    let token = dir.join("tok.txt");
    std::fs::write(&token, "secret").unwrap();
    let cfg = dir.join("config.json");
    std::fs::write(
        &cfg,
        format!(
            r#"{{"sources":[],"collections":[{{"name":"a"}},{{"name":"b"}}],"data_dir":"{}","token_file":"{}"}}"#,
            data.to_string_lossy().replace('\\', "/"),
            token.to_string_lossy().replace('\\', "/")
        ),
    )
    .unwrap();

    let out = subd().arg("status").arg(&cfg).output().unwrap();
    assert!(out.status.success(), "{out:?}");
    let text = String::from_utf8_lossy(&out.stdout);
    assert!(text.contains("collections: a, b\n"), "{text}");
    assert!(text.contains("token:    configured (from"), "{text}");
    assert!(text.contains("tok.txt)"), "{text}");
    assert!(text.contains("registry backup: 3 bytes"), "{text}");
    assert!(
        text.contains("sources: 2 (1 failed, pool unique 2)"),
        "{text}"
    );
    // the marker belongs to its own row
    let row = |name: &str| {
        text.lines()
            .find(|l| l.contains(name))
            .unwrap_or_default()
            .trim_end()
            .to_string()
    };
    assert!(row("ok-src").ends_with("ok"), "{text}");
    assert!(row("bad-src").ends_with("FAILED"), "{text}");
    assert!(
        text.contains("artifact a:") && text.contains("artifact b:"),
        "{text}"
    );

    let out = subd().arg("history").arg(&cfg).output().unwrap();
    assert!(out.status.success(), "{out:?}");
    let text = String::from_utf8_lossy(&out.stdout);
    assert!(text.contains("a: 12 history file(s)"), "{text}");
    assert!(text.contains("b: 0 history file(s)"), "{text}");
    assert!(text.contains("... 2 older"), "{text}");
    // exactly the 10 newest are listed, the two oldest are only counted
    assert!(text.contains("2026-12-12T00-00-00Z"), "{text}");
    assert!(text.contains("2026-12-03T00-00-00Z"), "{text}");
    assert!(!text.contains("2026-12-02T00-00-00Z"), "{text}");
    assert!(!text.contains("2026-12-01T00-00-00Z"), "{text}");
}

#[test]
fn cli_status_and_history_edge_cases() {
    let dir = scratch("subd_cli_status_edges");
    let data = dir.join("data");
    std::fs::create_dir_all(&data).unwrap();
    // an unreadable report and an unparsable sources sidecar; registry.json is
    // missing entirely, which is a valid empty registry
    std::fs::write(data.join("report.json"), "{not json").unwrap();
    std::fs::write(data.join("sources.json"), "not json").unwrap();
    // exactly 10 history files: no "... older" line
    for i in 0..10 {
        std::fs::write(
            data.join(format!("main.2026-12-{:02}T00-00-00Z.json", i + 1)),
            "[]",
        )
        .unwrap();
    }
    // a name that only looks like a stamp is not history
    std::fs::write(data.join("main.foo.json"), "[]").unwrap();
    std::fs::write(data.join("pool.json"), "[]").unwrap();
    let cfg = dir.join("config.json");
    std::fs::write(
        &cfg,
        format!(
            r#"{{"sources":[],"collection":"main","data_dir":"{}"}}"#,
            data.to_string_lossy().replace('\\', "/")
        ),
    )
    .unwrap();

    let out = subd().arg("status").arg(&cfg).output().unwrap();
    assert!(out.status.success(), "{out:?}");
    let text = String::from_utf8_lossy(&out.stdout);
    assert!(
        text.contains("last sweep: report.json is unreadable"),
        "{text}"
    );
    // a missing registry is an empty one - not the error fallback (which also
    // prints "0 nodes")
    assert!(text.contains("registry: 0 nodes"), "{text}");
    assert!(!text.contains("UNREADABLE"), "{text}");
    // the broken sources sidecar is skipped, not printed as an empty block
    assert!(!text.contains("sources:"), "{text}");

    let out = subd().arg("history").arg(&cfg).output().unwrap();
    assert!(out.status.success(), "{out:?}");
    let text = String::from_utf8_lossy(&out.stdout);
    assert!(text.contains("main: 10 history file(s)"), "{text}");
    assert!(!text.contains("older"), "{text}");
    assert!(!text.contains("foo"), "{text}");

    // one more file flips the boundary: 11 -> "... 1 older", the oldest hidden
    std::fs::write(data.join("main.2026-12-11T00-00-00Z.json"), "[]").unwrap();
    let out = subd().arg("history").arg(&cfg).output().unwrap();
    let text = String::from_utf8_lossy(&out.stdout);
    assert!(text.contains("main: 11 history file(s)"), "{text}");
    assert!(text.contains("... 1 older"), "{text}");
    // both ends of the boundary: the newest 10 are listed, the 11th is not
    assert!(text.contains("2026-12-11T00-00-00Z"), "{text}");
    assert!(text.contains("2026-12-02T00-00-00Z"), "{text}");
    assert!(!text.contains("2026-12-01T00-00-00Z"), "{text}");

    // a sources sidecar without the key is malformed: no block at all
    std::fs::write(data.join("sources.json"), r#"{"pool_unique":1}"#).unwrap();
    let out = subd().arg("status").arg(&cfg).output().unwrap();
    let text = String::from_utf8_lossy(&out.stdout);
    assert!(!text.contains("sources:"), "{text}");
    // ... while an explicit empty list is reported
    std::fs::write(
        data.join("sources.json"),
        r#"{"sources":[],"pool_unique":0}"#,
    )
    .unwrap();
    let out = subd().arg("status").arg(&cfg).output().unwrap();
    let text = String::from_utf8_lossy(&out.stdout);
    assert!(
        text.contains("sources: 0 (0 failed, pool unique 0)"),
        "{text}"
    );
    // valid JSON of the wrong type is skipped the same way
    std::fs::write(data.join("sources.json"), "[]").unwrap();
    let out = subd().arg("status").arg(&cfg).output().unwrap();
    assert!(
        !String::from_utf8_lossy(&out.stdout).contains("sources:"),
        "{out:?}"
    );

    // an empty pool is benched, a broken one is explained (both exit 0)
    let out = subd().arg("bench").arg(&cfg).output().unwrap();
    assert!(out.status.success(), "{out:?}");
    let text = String::from_utf8_lossy(&out.stdout);
    assert!(text.contains("ms/iter"), "{text}");
    assert!(text.contains("0 links"), "{text}");
    // a corrupt pool is not "no pool": it exists and cannot be read
    std::fs::write(data.join("pool.json"), "{broken").unwrap();
    let out = subd().arg("bench").arg(&cfg).output().unwrap();
    assert!(out.status.success(), "{out:?}");
    let text = String::from_utf8_lossy(&out.stdout);
    assert!(text.contains("is corrupt"), "{text}");
    // a valid JSON pool of the wrong shape is explained the same way
    std::fs::write(data.join("pool.json"), "{}").unwrap();
    let out = subd().arg("bench").arg(&cfg).output().unwrap();
    assert!(out.status.success(), "{out:?}");
    let text = String::from_utf8_lossy(&out.stdout);
    assert!(text.contains("is corrupt"), "{text}");
    // an unreadable registry is not also counted as 0 nodes
    std::fs::write(data.join("registry.json"), "[]").unwrap();
    let out = subd().arg("status").arg(&cfg).output().unwrap();
    let text = String::from_utf8_lossy(&out.stdout);
    assert!(text.contains("registry: UNREADABLE"), "{text}");
    assert!(!text.contains("registry: 0 nodes"), "{text}");

    // a report that is valid JSON but not an object is still shown, not fatal
    std::fs::write(data.join("report.json"), "[]").unwrap();
    let out = subd().arg("status").arg(&cfg).output().unwrap();
    assert!(out.status.success(), "{out:?}");
    assert!(
        String::from_utf8_lossy(&out.stdout).contains("last sweep: []"),
        "{out:?}"
    );

    // a data dir that does not exist at all is summarized, not created
    let missing = dir.join("missing-data");
    std::fs::write(
        &cfg,
        format!(
            r#"{{"sources":[],"collection":"main","data_dir":"{}"}}"#,
            missing.to_string_lossy().replace('\\', "/")
        ),
    )
    .unwrap();
    let out = subd().arg("status").arg(&cfg).output().unwrap();
    assert!(out.status.success(), "{out:?}");
    let text = String::from_utf8_lossy(&out.stdout);
    assert!(text.contains("last sweep: no report yet"), "{text}");
    assert!(text.contains("registry: 0 nodes"), "{text}");
    assert!(!missing.exists(), "status created the data dir");
}

#[test]
fn cli_backup_reports_skipped_retention() {
    let dir = scratch("subd_cli_backup_skip");
    let data = dir.join("data");
    std::fs::create_dir_all(&data).unwrap();
    std::fs::write(data.join("registry.json"), "{}").unwrap();
    let cfg = dir.join("config.json");
    let write_cfg = |keep: bool| {
        std::fs::write(
            &cfg,
            format!(
                r#"{{"sources":[],"data_dir":"{}"{}}}"#,
                data.to_string_lossy().replace('\\', "/"),
                if keep { r#","backup_keep":1"# } else { "" }
            ),
        )
        .unwrap();
    };
    // two backups without retention
    write_cfg(false);
    for _ in 0..2 {
        let out = subd().arg("backup").arg(&cfg).output().unwrap();
        assert!(out.status.success(), "{out:?}");
    }
    // a writer holds the lock, so the retention cannot run; the level is set
    // explicitly so the message does not depend on the developer's SUBD_LOG
    write_cfg(true);
    let lock = subd::lock::DataLock::acquire(&data).unwrap();
    let out = subd()
        .arg("backup")
        .arg(&cfg)
        .env("SUBD_LOG", "info")
        .output()
        .unwrap();
    drop(lock);
    assert!(out.status.success(), "{out:?}");
    let text =
        String::from_utf8_lossy(&out.stdout).to_string() + &String::from_utf8_lossy(&out.stderr);
    assert!(text.contains("retention skipped"), "{text}");
    // no pruning happened: both old copies survive
    let copies = std::fs::read_dir(data.join("backups"))
        .unwrap()
        .flatten()
        .filter(|e| e.file_type().map(|t| t.is_dir()).unwrap_or(false))
        .count();
    assert_eq!(copies, 3);
}

#[test]
fn cli_build_reports_failure() {
    use std::io::{Read, Write};
    let dir = scratch("subd_cli_build");
    let data = dir.join("data");
    std::fs::create_dir_all(&data).unwrap();
    let data_arg = data.to_string_lossy().replace('\\', "/");
    let cfg = dir.join("config.json");
    // no sources: nothing can be built
    std::fs::write(&cfg, format!(r#"{{"sources":[],"data_dir":"{data_arg}"}}"#)).unwrap();
    let out = subd().arg("build").arg(&cfg).output().unwrap();
    assert_eq!(out.status.code(), Some(1), "{out:?}");
    assert!(
        String::from_utf8_lossy(&out.stderr).contains("no sources configured"),
        "{out:?}"
    );
    // a source that serves parsable links succeeds
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    std::fs::write(
        &cfg,
        format!(
            r#"{{"sources":[{{"name":"local","url":"http://127.0.0.1:{}/sub"}}],"data_dir":"{data_arg}"}}"#,
            addr.port()
        ),
    )
    .unwrap();
    let child = subd()
        .arg("build")
        .arg(&cfg)
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .spawn()
        .unwrap();
    let mut s = accept_within(&listener).expect("build did not connect");
    let mut buf = [0u8; 2048];
    let _ = s.read(&mut buf);
    let body = "vless://u@h.com:443?security=tls#n";
    let resp = format!(
        "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
        body.len(),
        body
    );
    let _ = s.write_all(resp.as_bytes());
    let out = child.wait_with_output().unwrap();
    assert!(out.status.success(), "{out:?}");
    let pool: Vec<serde_json::Value> =
        serde_json::from_str(&std::fs::read_to_string(data.join("pool.json")).unwrap()).unwrap();
    assert_eq!(pool.len(), 1);
}

#[test]
fn cli_serve_rejects_an_unusable_collection_name() {
    let dir = scratch("subd_cli_serve_bad");
    let data = dir.join("data");
    std::fs::create_dir_all(&data).unwrap();
    let cfg = dir.join("config.json");
    std::fs::write(
        &cfg,
        format!(
            r#"{{"sources":[],"collection":"a?b","data_dir":"{}","listen":"127.0.0.1:0"}}"#,
            data.to_string_lossy().replace('\\', "/")
        ),
    )
    .unwrap();
    let mut child = subd()
        .arg("serve")
        .arg(&cfg)
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .spawn()
        .unwrap();
    // a regression must fail this test, not hang the suite
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(15);
    loop {
        match child.try_wait().unwrap() {
            Some(status) => {
                assert_eq!(status.code(), Some(1));
                break;
            }
            None if std::time::Instant::now() > deadline => {
                child.kill().unwrap();
                panic!("serve did not reject the collection name");
            }
            None => std::thread::sleep(std::time::Duration::from_millis(20)),
        }
    }
    let out = child.wait_with_output().unwrap();
    let text =
        String::from_utf8_lossy(&out.stdout).to_string() + &String::from_utf8_lossy(&out.stderr);
    assert!(text.contains("a?b"), "{text}");
}

#[test]
fn cli_check_reports_failure() {
    let dir = scratch("subd_cli_check");
    let data = dir.join("data");
    std::fs::create_dir_all(&data).unwrap();
    let cfg = dir.join("config.json");
    std::fs::write(
        &cfg,
        format!(
            r#"{{"sources":[],"data_dir":"{}","test":{{"xray_bin":"definitely-not-xray-xyz"}}}}"#,
            data.to_string_lossy().replace('\\', "/")
        ),
    )
    .unwrap();
    let out = subd().arg("check").arg(&cfg).output().unwrap();
    assert_eq!(out.status.code(), Some(1), "{out:?}");
}

/// Start `subd <sub>` on a free loopback port, send `sig` once it serves, and
/// require a prompt clean exit (0). A signal death has no exit code, so the
/// assertion fails when the handler does not cover the signal.
#[cfg(unix)]
fn stops_cleanly(sub: &str, sig: &str, name: &str) {
    let dir = scratch(&format!("subd_cli_signal_{sub}_{name}"));
    let data = dir.join("data");
    std::fs::create_dir_all(&data).unwrap();
    // a free port: bind one, keep only its number and let the child bind it
    let port = {
        let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        l.local_addr().unwrap().port()
    };
    let cfg = dir.join("config.json");
    std::fs::write(
        &cfg,
        format!(
            r#"{{"sources":[],"data_dir":"{}","listen":"127.0.0.1:{port}"}}"#,
            data.to_string_lossy().replace('\\', "/")
        ),
    )
    .unwrap();
    let mut child = KillOnDrop(
        subd()
            .arg(sub)
            .arg(&cfg)
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .spawn()
            .unwrap(),
    );
    // signal only once it serves; the handler is installed before the bind
    // (main.rs), so a successful connect means it is in place
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(30);
    loop {
        if std::net::TcpStream::connect(("127.0.0.1", port)).is_ok() {
            break;
        }
        assert!(
            std::time::Instant::now() < deadline,
            "{sub} did not start listening"
        );
        std::thread::sleep(std::time::Duration::from_millis(50));
    }
    // the shell builtin: `kill` is not a separate binary everywhere
    let sent = Command::new("sh")
        .args(["-c", &format!("kill {sig} {}", child.0.id())])
        .status()
        .unwrap();
    assert!(sent.success(), "kill {sig} failed");
    // a regression must fail this test, not hang the suite
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(30);
    let status = loop {
        if let Some(st) = child.0.try_wait().unwrap() {
            break st;
        }
        assert!(
            std::time::Instant::now() < deadline,
            "{sub} ignored SIG{name}"
        );
        std::thread::sleep(std::time::Duration::from_millis(20));
    };
    assert_eq!(status.code(), Some(0), "{sub} SIG{name}: {status:?}");
}

/// Ctrl-C is not the only way a service is stopped: systemd, `docker stop`
/// and a closed terminal send SIGTERM/SIGHUP. They must ask the loop to stop
/// (so in-flight probes finish), not kill the process with its probes.
/// `serve` has no loop to drain, but as container PID 1 it would ignore the
/// default SIGTERM and be SIGKILLed after the grace period.
#[cfg(unix)]
#[test]
fn cli_stops_cleanly_on_termination_signals() {
    for (sig, name) in [("-TERM", "TERM"), ("-HUP", "HUP")] {
        stops_cleanly("run", sig, name);
    }
    stops_cleanly("serve", "-TERM", "TERM");
}

/// An Xray too old for the generated outbound settings aborts the sweep with
/// a clear error instead of marking every node dead (registry poisoning).
#[cfg(unix)]
#[test]
fn cli_check_refuses_an_old_xray() {
    use std::os::unix::fs::PermissionsExt;
    let dir = scratch("subd_cli_old_xray");
    let data = dir.join("data");
    std::fs::create_dir_all(&data).unwrap();
    let fake = dir.join("xray");
    std::fs::write(
        &fake,
        "#!/bin/sh\necho 'Xray 25.3.6 (Xray, Penetrates Everything.)'\n",
    )
    .unwrap();
    std::fs::set_permissions(&fake, std::fs::Permissions::from_mode(0o755)).unwrap();
    let cfg = dir.join("config.json");
    std::fs::write(
        &cfg,
        format!(
            r#"{{"sources":[],"data_dir":"{}","test":{{"xray_bin":"{}"}}}}"#,
            data.to_string_lossy().replace('\\', "/"),
            fake.to_string_lossy().replace('\\', "/")
        ),
    )
    .unwrap();
    let out = subd().arg("check").arg(&cfg).output().unwrap();
    assert_eq!(out.status.code(), Some(1), "{out:?}");
    let text =
        String::from_utf8_lossy(&out.stderr).to_string() + &String::from_utf8_lossy(&out.stdout);
    assert!(text.contains("too old"), "{text}");
    // nothing was written: no registry, no artifact
    assert!(!data.join("registry.json").exists());
}

#[test]
fn cli_usage_and_exit_codes() {
    let out = subd().output().unwrap();
    assert_eq!(out.status.code(), Some(2));
    assert!(String::from_utf8_lossy(&out.stderr).contains("usage:"));
    let out = subd().arg("--version").output().unwrap();
    assert!(out.status.success());
    assert!(String::from_utf8_lossy(&out.stdout).starts_with("subd "));
    let out = subd().arg("definitely-not-a-command").output().unwrap();
    assert_eq!(out.status.code(), Some(2));
    let out = subd().arg("backup-rm").output().unwrap();
    assert_eq!(out.status.code(), Some(2));
    assert!(String::from_utf8_lossy(&out.stderr).contains("usage:"));
    let out = subd().arg("restore").output().unwrap();
    assert_eq!(out.status.code(), Some(2));
}

#[test]
fn cli_nodes_rejects_unknown_flags() {
    let dir = scratch("subd_cli_nodes_flags");
    let data = dir.join("data");
    std::fs::create_dir_all(&data).unwrap();
    std::fs::write(data.join("registry.json"), "{}").unwrap();
    let cfg = dir.join("config.json");
    std::fs::write(
        &cfg,
        format!(
            r#"{{"sources":[],"data_dir":"{}"}}"#,
            data.to_string_lossy().replace('\\', "/")
        ),
    )
    .unwrap();
    // a typo'd flag must not silently replace the config path
    let out = subd()
        .arg("nodes")
        .arg(&cfg)
        .arg("--bogus")
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(2), "{out:?}");
    // both forms of the limit work
    for args in [vec!["nodes", "--limit=1"], vec!["nodes", "--limit", "1"]] {
        let out = subd().args(&args).arg(&cfg).output().unwrap();
        assert!(out.status.success(), "{args:?}: {out:?}");
    }
}

#[test]
fn cli_status_reports_an_unusable_token_file() {
    let dir = scratch("subd_cli_status_token");
    let data = dir.join("data");
    std::fs::create_dir_all(&data).unwrap();
    let token = dir.join("token");
    let cfg = dir.join("config.json");
    std::fs::write(
        &cfg,
        format!(
            r#"{{"sources":[],"data_dir":"{}","token_file":"{}"}}"#,
            data.to_string_lossy().replace('\\', "/"),
            token.to_string_lossy().replace('\\', "/")
        ),
    )
    .unwrap();
    // the key is set but the file is missing: not "configured"
    let out = subd().arg("status").arg(&cfg).output().unwrap();
    assert!(out.status.success(), "{out:?}");
    let text = String::from_utf8_lossy(&out.stdout);
    assert!(text.contains("configured but unusable"), "{text}");
    std::fs::write(&token, "tok").unwrap();
    let out = subd().arg("status").arg(&cfg).output().unwrap();
    let text = String::from_utf8_lossy(&out.stdout);
    assert!(text.contains("configured (from"), "{text}");
    assert!(
        !text.contains("tok\n"),
        "the token itself was printed: {text}"
    );
}

#[cfg(unix)]
#[test]
fn cli_non_utf8_argument_is_an_error() {
    use std::os::unix::ffi::OsStrExt;
    let bad = std::ffi::OsStr::from_bytes(b"bad\xff.json");
    let out = subd().arg("status").arg(bad).output().unwrap();
    // args_os + a clean error: a panic would be 101
    assert_eq!(out.status.code(), Some(2), "{out:?}");
    assert!(
        String::from_utf8_lossy(&out.stderr).contains("not valid UTF-8"),
        "{out:?}"
    );
}

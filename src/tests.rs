use crate::check::display_name;
use crate::format;
use crate::parse;

const VLESS: &str = "vless://11111111-2222-3333-4444-555555555555@example.com:443?type=xhttp&security=tls&sni=example.com&fp=firefox&path=%2Fabc&mode=packet-up&extra=%7B%22xPaddingBytes%22%3A%22100-200%22%7D#Test%20Node";

#[test]
fn parses_vless_xhttp() {
    let p = parse::parse_link(VLESS).expect("vless");
    assert_eq!(p.kind, "vless");
    assert_eq!(p.server, "example.com");
    assert_eq!(p.port, 443);
    assert!(p.tls);
    assert_eq!(p.sni.as_deref(), Some("example.com"));
    let x = p.xhttp.as_ref().expect("xhttp");
    assert_eq!(x.path, "/abc");
    assert_eq!(x.mode, "packet-up");
    assert_eq!(x.extra.as_ref().unwrap()["xPaddingBytes"], "100-200");
    assert_eq!(p.name.as_deref(), Some("Test Node"));
    assert!(p.is_secure());
}

#[test]
fn link_round_trip() {
    let p = parse::parse_link(VLESS).unwrap();
    let link = format::link(&p).unwrap();
    let q = parse::parse_link(&link).expect("round trip");
    assert_eq!(q.ident(), p.ident());
    assert_eq!(q.xhttp.as_ref().unwrap().path, "/abc");
    assert_eq!(q.sni, p.sni);
}

#[test]
fn parses_base64_source() {
    let raw = "vless://a@b.com:443?security=tls#x\ntrojan://secret@c.com:8443?sni=c.com#y";
    let encoded = parse::b64_encode(raw);
    let list = parse::parse_source(&encoded);
    assert_eq!(list.len(), 2);
    assert_eq!(list[0].kind, "vless");
    assert_eq!(list[1].kind, "trojan");
}

#[test]
fn parses_vmess() {
    let body = r#"{"v":"2","ps":"n","add":"h.com","port":"443","id":"11111111-2222-3333-4444-555555555555","aid":"0","net":"ws","path":"/w","tls":"tls","sni":"h.com"}"#;
    let link = format!("vmess://{}", parse::b64_encode(body));
    let p = parse::parse_link(&link).expect("vmess");
    assert_eq!(p.kind, "vmess");
    assert_eq!(p.server, "h.com");
    assert!(p.tls);
    assert_eq!(p.ws.as_ref().unwrap().path, "/w");
}

#[test]
fn insecure_is_rejected_by_policy() {
    // every protocol that can carry a "do not verify" flag must keep it
    for link in [
        "trojan://pw@h.com:443?sni=h.com&allowInsecure=1#x",
        "trojan://pw@h.com:443?sni=h.com&allowInsecure=true#x",
        "vless://u@h.com:443?security=tls&allowInsecure=1#x",
        "hysteria2://pw@h.com:443?insecure=true#x",
        "tuic://u:pw@h.com:443?allow_insecure=1#x",
        "tuic://u:pw@h.com:443?insecure=true#x",
        "anytls://pw@h.com:443?insecure=1#x",
        "anytls://pw@h.com:443?allow_insecure=TRUE#x",
    ] {
        let p = parse::parse_link(link).unwrap_or_else(|| panic!("no proxy: {link}"));
        assert!(!p.is_secure(), "{link}");
    }
    // vmess carries it in its JSON (string, bool, verify_cert)
    for extra in [
        r#""allowInsecure":"1""#,
        r#""allowInsecure":true"#,
        r#""insecure":"true""#,
        r#""verify_cert":false"#,
    ] {
        let body = format!(
            r#"{{"v":"2","ps":"n","add":"h.com","port":"443","id":"u","aid":"0","net":"ws","path":"/w","tls":"tls","sni":"h.com",{extra}}}"#
        );
        let p = parse::parse_link(&format!("vmess://{}", parse::b64_encode(&body))).unwrap();
        assert!(!p.is_secure(), "{extra}");
    }
    // reality verifies with its own key: the TLS flag is meaningless there
    assert!(
        parse::parse_link("vless://u@h.com:443?security=reality&pbk=k&sid=s&insecure=1#x")
            .unwrap()
            .is_secure()
    );
    // ... but an empty key authenticates nothing: it must not exempt the node
    let empty_key: crate::model::Proxy = serde_json::from_str(
        r#"{"type":"vless","server":"h.com","port":443,"uuid":"u","skip-cert-verify":true,"reality-opts":{"public-key":"","short-id":""}}"#,
    )
    .unwrap();
    assert!(!empty_key.is_secure(), "{empty_key:?}");
    // "0"/"false" and absent flags must not reject a normal node
    for link in [
        "vless://u@h.com:443?security=tls#x",
        "vless://u@h.com:443?security=tls&insecure=0#x",
        "vless://u@h.com:443?security=tls&allowInsecure=false#x",
    ] {
        assert!(parse::parse_link(link).unwrap().is_secure(), "{link}");
    }
    let plain = parse::parse_link("ss://YWVzLTEyOC1nY206cHc=@h.com:8388#s").unwrap();
    assert_eq!(plain.kind, "ss");
    assert!(!plain.is_secure());
}

fn node(flag: &str) -> crate::model::Proxy {
    parse::parse_link(&format!("vless://u@h.com:443?security=tls#{} test", flag)).unwrap()
}

#[test]
fn name_shows_short_side() {
    let all = 11;
    let one = vec!["YouTube".to_string()];
    // same entry/exit country -> one flag
    assert_eq!(
        display_name(&node("🇩🇪"), &one, all, "DE", "DE"),
        "🇩🇪 | YouTube"
    );
    // different -> arrow
    assert_eq!(
        display_name(&node("🇩🇪"), &one, all, "DE", "NL"),
        "🇩🇪→🇳🇱 | YouTube"
    );
    // everything works -> no list
    let every: Vec<String> = (0..all).map(|i| format!("S{i}")).collect();
    assert_eq!(
        display_name(&node("🇩🇪"), &every, all, "DE", "DE"),
        "🇩🇪 | all"
    );
    // unknown entry falls back to the flag in the source name
    assert_eq!(display_name(&node("🇫🇮"), &one, all, "", ""), "🇫🇮 | YouTube");
    assert_eq!(
        display_name(&node("no flag"), &one, all, "", ""),
        "? | YouTube"
    );
}

#[test]
fn clash_yaml_has_valid_indentation() {
    let p = parse::parse_link(VLESS).unwrap();
    let yaml = format::to_clash(&[p]);
    assert!(yaml.contains("proxies:"));
    assert!(yaml.contains("  - "));
    // continuation keys of the first item are indented under the dash
    assert!(yaml.lines().any(|l| l.starts_with("    ")));
}

#[test]
fn clash_represents_httpupgrade_as_ws_upgrade() {
    // mihomo knows ws/http/h2/grpc/xhttp; httpupgrade maps to ws with the
    // HTTP-upgrade handshake (ws-opts.v2ray-http-upgrade), not to plain TCP
    let p = parse::parse_link(
        "vless://u@h.com:443?security=tls&type=httpupgrade&path=%2Fup&host=cdn.x.com#hu",
    )
    .unwrap();
    let yaml = format::to_clash(&[p]);
    assert!(yaml.contains("network: \"ws\""), "{yaml}");
    assert!(yaml.contains("v2ray-http-upgrade: true"), "{yaml}");
    assert!(yaml.contains("path: \"/up\""), "{yaml}");
    assert!(yaml.contains("Host: \"cdn.x.com\""), "{yaml}");
    // quoted booleans/numbers would be strings for mihomo
    assert!(yaml.contains("tls: true"), "{yaml}");
    assert!(yaml.contains("port: 443"), "{yaml}");
}

#[test]
fn clash_yaml_escapes_hostile_names() {
    let mut p = parse::parse_link(VLESS).unwrap();
    p.name = Some("line\nbreak \"q\" \u{1} true".into());
    let yaml = format::to_clash(&[p]);
    assert!(
        yaml.contains(r#"name: "line\nbreak \"q\" \u0001 true""#),
        "{yaml}"
    );
    // line/paragraph separators and a BOM are breaks or errors in YAML 1.1
    let mut p = parse::parse_link(VLESS).unwrap();
    p.name = Some("sep\u{2028}\u{2029}bom\u{feff}".into());
    let yaml = format::to_clash(&[p]);
    for esc in ["\\u2028", "\\u2029", "\\ufeff"] {
        assert!(yaml.contains(esc), "missing {esc}: {yaml}");
    }
}

#[test]
fn clash_yaml_emits_empty_containers() {
    let p = parse::parse_link("vless://u@h.com:443?type=ws&security=tls&path=%2Fw#x").unwrap();
    let yaml = format::to_clash(&[p]);
    assert!(yaml.contains("headers: {}"), "yaml:\n{yaml}");
}

#[test]
fn vmess_h2_maps_to_http() {
    let body = r#"{"v":"2","ps":"n","add":"h.com","port":"443","id":"u","aid":"0","net":"h2","path":"/","tls":"tls","sni":"h.com"}"#;
    let link = format!("vmess://{}", parse::b64_encode(body));
    let p = parse::parse_link(&link).expect("vmess");
    assert_eq!(p.network.as_deref(), Some("http"));
}

#[test]
fn vless_flow_reaches_xray_outbound() {
    let p = parse::parse_link("vless://u@h.com:443?security=tls&flow=xtls-rprx-vision#v").unwrap();
    let ob = crate::xray::outbound(&p).expect("outbound");
    assert_eq!(ob["settings"]["flow"], "xtls-rprx-vision");
}

#[test]
fn xray_outbound_uses_the_flat_settings_form() {
    // the nested vnext/servers form was removed in Xray 26.12.22; the flat
    // one exists since 25.10.15 (MIN_VERSION)
    let p = parse::parse_link(VLESS).unwrap();
    let ob = crate::xray::outbound(&p).unwrap();
    assert!(ob["settings"]["vnext"].is_null(), "{ob}");
    assert_eq!(ob["settings"]["address"], p.server);
    assert_eq!(ob["settings"]["port"], p.port);
    // reality is only supported on raw/xhttp/grpc (Xray refuses the rest)
    let rw =
        parse::parse_link("vless://u@h.com:443?security=reality&pbk=PUB&sid=ab&type=ws#r").unwrap();
    assert!(crate::xray::outbound(&rw).is_none());
    // the version is parsed from `xray version`; unreadable output must not
    // make the sweep refuse to run
    assert_eq!(
        crate::xray::parse_xray_version(
            "Xray 26.12.22 (Xray, Penetrates Everything.) cb0b20e (go1.27.5 linux/amd64)"
        ),
        Some((26, 12, 22))
    );
    assert_eq!(
        crate::xray::parse_xray_version("Xray 1.8.24 (Xray, Penetrates Everything.)"),
        Some((1, 8, 24))
    );
    assert!(
        crate::xray::parse_xray_version("Xray 1.8.24 (Xray, Penetrates Everything.)").unwrap()
            < crate::xray::MIN_VERSION
    );
    assert_eq!(
        crate::xray::parse_xray_version("Xray 25.10.15"),
        Some(crate::xray::MIN_VERSION)
    );
    assert_eq!(crate::xray::parse_xray_version("no version here"), None);
    assert_eq!(crate::xray::parse_xray_version(""), None);
}

#[test]
fn the_host_reaches_xray_as_a_field() {
    // Xray refuses a Host inside `headers` (httpupgrade errors out, ws warns
    // about the deprecated form) and reads the request host from `host`
    let x: crate::model::Proxy = serde_json::from_str(
        r#"{"type":"vless","server":"h.com","port":443,"uuid":"u","tls":true,"network":"xhttp","xhttp-opts":{"path":"/x","mode":"auto","host":"cdn"}}"#,
    )
    .unwrap();
    let ob = crate::xray::outbound(&x).unwrap();
    assert_eq!(ob["streamSettings"]["xhttpSettings"]["host"], "cdn");
    assert!(
        ob["streamSettings"]["xhttpSettings"]["headers"].is_null(),
        "{ob}"
    );
    let hu: crate::model::Proxy = serde_json::from_str(
        r#"{"type":"vless","server":"h.com","port":443,"uuid":"u","tls":true,"network":"httpupgrade","ws-opts":{"path":"/hu","headers":{"Host":"cdn.hu","X-Test":"1"}}}"#,
    )
    .unwrap();
    let ob = crate::xray::outbound(&hu).unwrap();
    let st = &ob["streamSettings"]["httpupgradeSettings"];
    assert_eq!(st["host"], "cdn.hu");
    assert_eq!(st["headers"]["X-Test"], "1");
    assert!(st["headers"]["Host"].is_null(), "{ob}");
}

#[test]
fn stale_probe_cleanup_ignores_odd_names() {
    let dir = temp_dir("subd_test_probe_cleanup");
    for n in ["cfg_.json", "cfg_1_2_3.json", "notours.json"] {
        std::fs::write(dir.join(n), "x").unwrap();
    }
    // make the real probe file old
    let f = std::fs::File::options()
        .write(true)
        .open(dir.join("cfg_1_2_3.json"))
        .unwrap();
    f.set_modified(std::time::SystemTime::UNIX_EPOCH + std::time::Duration::from_secs(1000))
        .unwrap();
    // `cfg_.json` used to panic this (a bad slice)
    crate::xray::cleanup_stale_probe_files(
        dir.to_str().unwrap(),
        std::time::Duration::from_secs(3600),
    );
    assert!(dir.join("cfg_.json").exists());
    assert!(dir.join("notours.json").exists());
    assert!(!dir.join("cfg_1_2_3.json").exists());
}

#[test]
fn output_within_drains_a_chatty_child() {
    let dir = temp_dir("subd_test_output_within");
    let big = dir.join("big.txt");
    std::fs::write(&big, "x".repeat(1 << 20)).unwrap();
    #[cfg(windows)]
    let cmd = {
        let mut c = std::process::Command::new("cmd");
        c.args(["/C", "type"]).arg(&big);
        c
    };
    #[cfg(unix)]
    let cmd = {
        let mut c = std::process::Command::new("cat");
        c.arg(&big);
        c
    };
    // 1 MiB through a ~64 KiB pipe: without draining, the child blocks forever
    let out = crate::xray::output_within(cmd, std::time::Duration::from_secs(5))
        .expect("timed out on a full pipe");
    assert_eq!(out.len(), 1 << 20);
}

#[test]
fn a_probe_uses_its_own_socks_credentials() {
    let p = parse::parse_link(VLESS).unwrap();
    let v = crate::xray::config(&p, 1080, Some(("subd", "42-7"))).unwrap();
    // only this probe's Xray accepts them: another worker's port cannot answer
    assert_eq!(v["inbounds"][0]["settings"]["auth"], "password");
    assert_eq!(v["inbounds"][0]["settings"]["accounts"][0]["user"], "subd");
    assert_eq!(v["inbounds"][0]["settings"]["accounts"][0]["pass"], "42-7");
    // the plain form (bench, tests) stays noauth
    let v = crate::xray::config(&p, 1080, None).unwrap();
    assert_eq!(v["inbounds"][0]["settings"]["auth"], "noauth");
}

#[test]
fn singbox_skips_xhttp() {
    let p = parse::parse_link(VLESS).unwrap();
    let doc = format::to_singbox(&[p]);
    let v: serde_json::Value = serde_json::from_str(&doc).unwrap();
    // selector + direct only: xhttp is not expressible in sing-box
    assert_eq!(v["outbounds"].as_array().unwrap().len(), 2);
}

#[test]
fn singbox_skips_unexpressible_transports() {
    // httpupgrade has no sing-box equivalent: skip the node, never downgrade
    let hu = parse::parse_link("vless://u@h.com:443?security=tls&type=httpupgrade&path=%2Fup#hu")
        .unwrap();
    let v: serde_json::Value = serde_json::from_str(&format::to_singbox(&[hu])).unwrap();
    assert_eq!(v["outbounds"].as_array().unwrap().len(), 2);
    // vmess h2 is expressible as the sing-box http transport
    let body = r#"{"v":"2","ps":"n","add":"h.com","port":"443","id":"u","aid":"0","net":"h2","path":"/","tls":"tls","sni":"h.com"}"#;
    let link = format!("vmess://{}", parse::b64_encode(body));
    let p = parse::parse_link(&link).unwrap();
    let v: serde_json::Value = serde_json::from_str(&format::to_singbox(&[p])).unwrap();
    assert_eq!(v["outbounds"].as_array().unwrap().len(), 3);
}

#[test]
fn metrics_render_from_data_dir() {
    let dir = temp_path("subd_test_metrics");
    std::fs::create_dir_all(&dir).unwrap();
    std::fs::write(
        dir.join("report.json"),
        r#"{"pool": 100, "up": 7, "ok": false, "duration_sec": 12, "checked_at_epoch": 1700000000, "services": {"YouTube": 5, "Telegram": 3}, "registry": 42, "collections": {"main": 6, "extra": 1}, "collections_kept": {"main": "shrank 10 -> 2", "second": "empty", "a\"b": "x\\y"}}"#,
    )
    .unwrap();
    std::fs::write(
        dir.join("sources.json"),
        r#"{"pool_kept": true, "sources": [{"name": "agg-a", "parsed": 10, "unique": 4, "failed": false}, {"name": "agg-b", "parsed": 0, "unique": 0, "failed": true}]}"#,
    )
    .unwrap();
    let text = crate::metrics::render(&dir);
    assert!(text.contains("subd_pool_nodes 100"));
    assert!(text.contains("subd_up_nodes 7"));
    // a failed sweep is visible even while /health stays green
    assert!(text.contains("subd_last_sweep_ok 0"));
    // the other value, and no series at all for an old report without it
    std::fs::write(dir.join("report.json"), r#"{"ok": true}"#).unwrap();
    assert!(crate::metrics::render(&dir).contains("subd_last_sweep_ok 1"));
    std::fs::write(dir.join("report.json"), r#"{"pool": 1}"#).unwrap();
    assert!(!crate::metrics::render(&dir).contains("subd_last_sweep_ok"));
    assert!(text.contains("subd_service_nodes{service=\"YouTube\"} 5"));
    assert!(text.contains("subd_last_sweep_timestamp_seconds 1700000000"));
    assert!(text.contains("subd_registry_entries 42"));
    assert!(text.contains("subd_collection_candidates{collection=\"main\"} 6"));
    // a kept collection is visible with a bounded reason (the numbers stay in
    // the report) and escaped labels
    assert!(
        text.contains("subd_collection_kept{collection=\"main\",reason=\"shrank\"} 1"),
        "{text}"
    );
    assert!(
        text.contains("subd_collection_kept{collection=\"second\",reason=\"empty\"} 1"),
        "{text}"
    );
    assert!(
        text.contains("subd_collection_kept{collection=\"a\\\"b\",reason=\"x\\\\y\"} 1"),
        "{text}"
    );
    assert!(!text.contains("shrank 10 -> 2"), "{text}");
    assert!(text.contains("subd_source_parsed_nodes{source=\"agg-a\"} 10"));
    assert!(text.contains("subd_source_failed{source=\"agg-b\"} 1"));
    assert!(text.contains("subd_source_unique_nodes{source=\"agg-a\"} 4"));
    // a kept stale pool is distinguishable from an empty one
    assert!(text.contains("subd_pool_kept 1"));
    // an empty kept map adds no family at all
    std::fs::write(dir.join("report.json"), r#"{"collections_kept": {}}"#).unwrap();
    assert!(!crate::metrics::render(&dir).contains("subd_collection_kept"));
    let empty = temp_path("subd_test_metrics_empty");
    std::fs::create_dir_all(&empty).unwrap();
    assert_eq!(crate::metrics::render(&empty), "");
}

#[test]
fn legacy_artifact_still_parses() {
    let raw = include_str!("../tests/fixtures/old_artifact.json");
    let list: Vec<crate::model::Proxy> = serde_json::from_str(raw).expect("legacy artifact");
    assert_eq!(list.len(), 2);
    assert_eq!(list[0].kind, "vless");
    assert_eq!(list[0].xhttp.as_ref().unwrap().path, "/legacy");
    assert_eq!(list[1].kind, "hysteria2");
    // unknown future fields are ignored, known ones survive a round trip
    let again: Vec<crate::model::Proxy> =
        serde_json::from_str(&serde_json::to_string(&list).unwrap()).unwrap();
    assert_eq!(again[0].ident(), list[0].ident());
}

#[test]
fn bench_reports_every_phase() {
    let p = parse::parse_link(VLESS).unwrap();
    let out = crate::engine::bench(&[p]);
    for key in [
        "parse",
        "format b64",
        "format clash",
        "format singbox",
        "check local",
        "naming",
    ] {
        assert!(out.contains(key), "missing {key} in:\n{out}");
    }
}

#[test]
fn dns_resolve_is_bounded_and_cached() {
    assert_eq!(crate::xray::resolve_ip("127.0.0.1"), "127.0.0.1");
    let a = crate::xray::resolve_ip("localhost");
    let b = crate::xray::resolve_ip("localhost");
    assert_eq!(a, b);
    assert!(!a.is_empty());
}

#[cfg(unix)]
#[test]
fn an_open_token_mode_is_reported() {
    use std::os::unix::fs::PermissionsExt;
    let dir = temp_dir("subd_test_token_mode");
    let tf = dir.join("token");
    std::fs::write(&tf, "secret").unwrap();
    std::fs::set_permissions(&tf, std::fs::Permissions::from_mode(0o600)).unwrap();
    let p = tf.to_string_lossy().into_owned();
    assert_eq!(crate::config::token_mode_problem(&p), None);
    std::fs::set_permissions(&tf, std::fs::Permissions::from_mode(0o644)).unwrap();
    assert!(crate::config::token_mode_problem(&p).is_some());
}

#[test]
fn tcp_open_tries_every_resolved_address() {
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    let t = std::time::Duration::from_millis(500);
    // the first address has no listener: a single-address try would give up
    let addrs = vec!["127.0.0.2".to_string(), "127.0.0.1".to_string()];
    assert!(
        crate::xray::any_open(&addrs, port, t),
        "the second address was not tried"
    );
    assert!(!crate::xray::any_open(&addrs[..1], port, t));
    // a non-IP entry is skipped, not fatal
    assert!(crate::xray::any_open(
        &["not-an-ip".to_string(), "127.0.0.1".to_string()],
        port,
        t
    ));
}

#[test]
fn retest_priority_orders_and_skips_dead() {
    use crate::registry::Entry;
    let now = 1_000_000u64;
    assert_eq!(
        crate::check::retest_priority(&Entry::default(), now),
        Some(0)
    );
    let alive = Entry {
        last_epoch: now - 10,
        ..Default::default()
    };
    assert_eq!(crate::check::retest_priority(&alive, now), Some(1));
    let recent = Entry {
        last_epoch: now - 10,
        fails: 3,
        ..Default::default()
    };
    assert_eq!(crate::check::retest_priority(&recent, now), Some(2));
    let dead_now = Entry {
        last_epoch: now - 10,
        fails: 50,
        ..Default::default()
    };
    assert_eq!(crate::check::retest_priority(&dead_now, now), None);
    let dead_due = Entry {
        last_epoch: now - 90_000,
        fails: 50,
        ..Default::default()
    };
    assert_eq!(crate::check::retest_priority(&dead_due, now), Some(3));
}

#[test]
fn collections_select_sources_by_tag_or_name() {
    use crate::config::CollectionCfg;
    use crate::config::Source;
    let sources = vec![
        Source {
            name: "agg-a".into(),
            url: "https://a".into(),
            tags: vec!["generic".into()],
        },
        Source {
            name: "wl-b".into(),
            url: "https://b".into(),
            tags: vec!["whitelist".into()],
        },
    ];
    let mut a = parse::parse_link("vless://u@h.com:443?security=tls#x").unwrap();
    a.source = Some("agg-a".into());
    let mut b = parse::parse_link("vless://v@h2.com:443?security=tls#y").unwrap();
    b.source = Some("wl-b".into());
    let all = CollectionCfg {
        name: "all".into(),
        ..Default::default()
    };
    assert!(all.includes(&a, &sources) && all.includes(&b, &sources));
    let wl = CollectionCfg {
        name: "wl".into(),
        tags: vec!["whitelist".into()],
        ..Default::default()
    };
    assert!(wl.includes(&b, &sources) && !wl.includes(&a, &sources));
    let by_name = CollectionCfg {
        name: "one".into(),
        sources: vec!["agg-a".into()],
        ..Default::default()
    };
    assert!(by_name.includes(&a, &sources) && !by_name.includes(&b, &sources));
    // a proxy without a source never matches a filtered collection
    let unknown = parse::parse_link("vless://z@h3.com:443?security=tls#z").unwrap();
    assert!(!wl.includes(&unknown, &sources));
}

#[test]
fn effective_collections_defaults_to_single() {
    let cfg: crate::config::Config =
        serde_json::from_str(r#"{"sources":[],"collection":"main"}"#).unwrap();
    let cols = cfg.effective_collections();
    assert_eq!(cols.len(), 1);
    assert_eq!(cols[0].name, "main");
    let cfg2: crate::config::Config = serde_json::from_str(
        r#"{"sources":[],"collections":[{"name":"a"},{"name":"b","tags":["wl"]}]}"#,
    )
    .unwrap();
    assert_eq!(cfg2.effective_collections().len(), 2);
}

#[test]
fn artifact_history_rotation() {
    assert_eq!(
        crate::check::history_name("col", "2026-12-21T15:04:05Z"),
        "col.2026-12-21T15-04-05Z.json"
    );
    let dir = temp_path("subd_test_history");
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    std::fs::write(dir.join("col.json"), "current").unwrap();
    std::fs::write(dir.join("report.json"), "{}").unwrap();
    for i in 0..10 {
        std::fs::write(
            dir.join(format!("col.2026-12-{:02}T00-00-00Z.json", i + 1)),
            "x",
        )
        .unwrap();
    }
    crate::check::prune_history(&dir, "col", 3, None);
    let left: Vec<String> = std::fs::read_dir(&dir)
        .unwrap()
        .flatten()
        .map(|e| e.file_name().to_string_lossy().to_string())
        .collect();
    // newest 3 history files survive; current artifact and unrelated files are untouched
    assert_eq!(left.iter().filter(|n| n.starts_with("col.2026")).count(), 3);
    assert!(left.contains(&"col.json".to_string()));
    assert!(left.contains(&"report.json".to_string()));
    assert!(left.contains(&"col.2026-12-10T00-00-00Z.json".to_string()));
    // a collection without history: nothing pruned, nothing created
    let empty = temp_dir("subd_test_prune_empty");
    crate::check::prune_history(&empty, "newcol", 1, None);
    assert_eq!(std::fs::read_dir(&empty).unwrap().count(), 0);
}

#[test]
fn history_rotation_ignores_other_collections_with_the_same_prefix() {
    let dir = temp_dir("subd_test_history_prefix");
    std::fs::write(dir.join("a.json"), "current").unwrap();
    std::fs::write(dir.join("a.0.json"), "artifact of collection a.0").unwrap();
    for i in 1..=5 {
        std::fs::write(dir.join(format!("a.2026-12-0{i}T00-00-00Z.json")), "x").unwrap();
    }
    crate::check::prune_history(&dir, "a", 2, None);
    assert!(
        dir.join("a.0.json").exists(),
        "another collection's artifact was deleted"
    );
    assert!(dir.join("a.json").exists());
    assert_eq!(
        std::fs::read_dir(&dir)
            .unwrap()
            .flatten()
            .filter(|e| e.file_name().to_string_lossy().starts_with("a.2026"))
            .count(),
        2
    );
}

#[test]
fn registry_migrates_old_layout() {
    let dir = temp_path("subd_test_reg");
    std::fs::create_dir_all(&dir).unwrap();
    let path = dir.join("registry.json");
    std::fs::write(
        &path,
        r#"{"u@h.com:443":{"wins":2,"fails":0},"_geo":{"1.2.3.4":"SE"}}"#,
    )
    .unwrap();
    let reg = crate::registry::Registry::load(&path).unwrap();
    assert_eq!(reg.entries.len(), 1);
    assert_eq!(reg.geo.get("1.2.3.4").map(String::as_str), Some("SE"));
    reg.save(&path).unwrap();
    let raw: serde_json::Value =
        serde_json::from_str(&std::fs::read_to_string(&path).unwrap()).unwrap();
    assert_eq!(raw["_schema"], crate::registry::SCHEMA_VERSION);
    // the saved file loads back with the same content
    let reg2 = crate::registry::Registry::load(&path).unwrap();
    assert_eq!(reg2.entries.len(), 1);
    assert_eq!(reg2.geo.len(), 1);
}

#[test]
fn history_and_rollback_restore_an_artifact() {
    let dir = temp_dir("subd_test_rollback");
    let cfg: crate::config::Config = serde_json::from_str(&format!(
        r#"{{"sources":[],"collection":"main","data_dir":"{}"}}"#,
        dir.to_string_lossy().replace('\\', "/")
    ))
    .unwrap();
    std::fs::write(
        dir.join("main.json"),
        r#"[{"type":"vless","server":"new.com","port":443}]"#,
    )
    .unwrap();
    std::fs::write(
        dir.join("main.2026-12-21T00-00-00Z.json"),
        r#"[{"type":"vless","server":"old.com","port":443}]"#,
    )
    .unwrap();
    let list = crate::engine::history(&cfg);
    assert!(list.contains("2026-12-21T00-00-00Z"), "{list}");
    assert!(list.contains("1 history file"), "{list}");
    // a held data-dir lock (a sweep in another process) refuses the rollback
    let lock = crate::lock::DataLock::acquire(&dir).unwrap();
    assert!(crate::engine::rollback(&cfg, "main", "2026-12-21T00-00-00Z").is_err());
    drop(lock);
    let msg = crate::engine::rollback(&cfg, "main", "2026-12-21T00-00-00Z").unwrap();
    assert!(msg.contains("1 nodes"), "{msg}");
    let cur = std::fs::read_to_string(dir.join("main.json")).unwrap();
    assert!(cur.contains("old.com"), "{cur}");
    // the replaced artifact is kept as history: rollback is reversible
    assert_eq!(crate::check::history_files(&dir, "main").len(), 2);
    // the ':' form of a stamp is accepted too (history files use '-')
    let msg = crate::engine::rollback(&cfg, "main", "2026-12-21T00:00:00Z").unwrap();
    assert!(msg.contains("1 nodes"), "{msg}");
    // unknown stamp / unknown / reserved collection are errors
    assert!(crate::engine::rollback(&cfg, "main", "1999-01-01T00-00-00Z").is_err());
    assert!(crate::engine::rollback(&cfg, "registry", "2026-12-21T00-00-00Z").is_err());
    assert!(crate::engine::rollback(&cfg, "nope", "2026-12-21T00-00-00Z").is_err());
    // an unreadable current artifact is an error, not a silent overwrite:
    // the rollback would be irreversible (a directory makes the read fail
    // on every OS, unlike permissions which root ignores)
    std::fs::remove_file(dir.join("main.json")).unwrap();
    std::fs::create_dir(dir.join("main.json")).unwrap();
    let err = crate::engine::rollback(&cfg, "main", "2026-12-21T00-00-00Z").unwrap_err();
    assert!(err.contains("cannot read the current artifact"), "{err}");
}

#[test]
fn data_lock_is_exclusive_and_released_on_drop() {
    let dir = temp_dir("subd_test_lock");
    let a = crate::lock::DataLock::acquire(&dir).unwrap();
    // the OS lock is per handle, so even the same process is refused
    let err = match crate::lock::DataLock::acquire(&dir) {
        Ok(_) => panic!("a second lock was granted"),
        Err(e) => e,
    };
    assert!(err.contains("another subd process"), "{err}");
    drop(a);
    let _b = crate::lock::DataLock::acquire(&dir).unwrap();
}

#[test]
fn shared_lock_excludes_writers_and_backup_falls_back() {
    let dir = temp_dir("subd_test_lock_shared");
    // readers do not exclude each other ...
    let a = crate::lock::DataLock::acquire_shared(&dir).unwrap();
    let b = crate::lock::DataLock::acquire_shared(&dir).unwrap();
    // ... but they exclude a writer
    assert!(crate::lock::DataLock::acquire(&dir).is_err());
    let target = temp_dir("subd_test_lock_shared_target");
    // a backup under readers takes the shared lock and works
    assert!(
        crate::backup::snapshot_report(&dir, Some(&target))
            .unwrap()
            .1
    );
    drop(a);
    drop(b);
    let w = crate::lock::DataLock::acquire(&dir).unwrap();
    assert!(crate::lock::DataLock::acquire_shared(&dir).is_err());
    // a backup while a writer holds the lock still runs (best effort)
    assert!(
        !crate::backup::snapshot_report(&dir, Some(&target))
            .unwrap()
            .1
    );
    drop(w);
}

#[test]
fn retention_is_skipped_and_reported_when_the_data_dir_is_locked() {
    let dir = temp_dir("subd_test_retention_skip");
    let target = temp_dir("subd_test_retention_skip_target");
    std::fs::write(dir.join("a.json"), "a").unwrap();
    crate::backup::create_at(&dir, Some(&target), "2026-12-20T00:00:00Z").unwrap();
    crate::backup::create_at(&dir, Some(&target), "2026-12-21T00:00:00Z").unwrap();
    // a writer holds the exclusive lock while the backup runs
    let lock = crate::lock::DataLock::acquire(&dir).unwrap();
    let (path, locked) = crate::backup::snapshot_keep(&dir, Some(&target), 1).unwrap();
    drop(lock);
    // the new snapshot exists, but no lock was taken and pruning was skipped
    // (the user-visible message is covered by tests/cli.rs, independently of
    // the global log level)
    assert!(path.exists());
    assert!(!locked);
    let copies = std::fs::read_dir(&target)
        .unwrap()
        .flatten()
        .filter(|e| e.file_type().map(|t| t.is_dir()).unwrap_or(false))
        .count();
    assert_eq!(copies, 3);
}

#[test]
fn check_refuses_when_the_data_dir_is_locked() {
    let dir = temp_dir("subd_test_check_lock");
    let cfg: crate::config::Config = serde_json::from_str(&format!(
        r#"{{"sources":[],"data_dir":"{}"}}"#,
        dir.to_string_lossy().replace('\\', "/")
    ))
    .unwrap();
    let _lock = crate::lock::DataLock::acquire(&dir).unwrap();
    let err = crate::check::check(&cfg).unwrap_err();
    assert!(err.contains("another subd process"), "{err}");
}

#[test]
fn build_refuses_when_the_data_dir_is_locked() {
    let dir = temp_dir("subd_test_build_lock");
    let cfg: crate::config::Config = serde_json::from_str(&format!(
        r#"{{"sources":[],"data_dir":"{}"}}"#,
        dir.to_string_lossy().replace('\\', "/")
    ))
    .unwrap();
    let lock = crate::lock::DataLock::acquire(&dir).unwrap();
    // the busy lock is reported, not ignored
    assert!(crate::engine::build(&cfg).is_err());
    // nothing was written while another writer held the lock
    assert!(!dir.join("pool.json").exists());
    assert!(!dir.join("sources.json").exists());
    drop(lock);
    // no sources configured: the files are written, the build still fails
    assert!(crate::engine::build(&cfg).is_err());
    assert!(dir.join("pool.json").exists());
    assert!(dir.join("sources.json").exists());
}

#[test]
fn registry_save_keeps_the_previous_version() {
    let dir = temp_dir("subd_test_reg_bak");
    let path = dir.join("registry.json");
    let mut reg = crate::registry::Registry::default();
    reg.entries.insert(
        "old@h:443".into(),
        crate::registry::Entry {
            wins: 1,
            ..Default::default()
        },
    );
    reg.save(&path).unwrap();
    assert!(!dir.join("registry.json.bak").exists());
    reg.entries.insert("new@h:443".into(), Default::default());
    reg.save(&path).unwrap();
    let bak: serde_json::Value =
        serde_json::from_str(&std::fs::read_to_string(dir.join("registry.json.bak")).unwrap())
            .unwrap();
    assert!(bak.get("old@h:443").is_some());
    assert!(bak.get("new@h:443").is_none());
    let cur = crate::registry::Registry::load(&path).unwrap();
    assert_eq!(cur.entries.len(), 2);
}

#[test]
fn registry_prunes_dead_and_stale() {
    let now = 10_000_000u64;
    let mut reg = crate::registry::Registry::default();
    let alive = crate::registry::Entry {
        last_epoch: now - 1000,
        ..Default::default()
    };
    reg.entries.insert("alive".into(), alive);
    let dead = crate::registry::Entry {
        fails: 150,
        last_epoch: now - 1000,
        ..Default::default()
    };
    reg.entries.insert("dead".into(), dead);
    let stale = crate::registry::Entry {
        last_epoch: 10,
        ..Default::default()
    };
    reg.entries.insert("stale".into(), stale);
    let legacy = crate::registry::Entry::default(); // no epoch yet
    reg.entries.insert("legacy".into(), legacy);
    let pruned = reg.prune(30, 100, now);
    assert_eq!(pruned, 2);
    assert!(reg.entries.contains_key("alive"));
    assert!(reg.entries.contains_key("legacy"));
    assert!(!reg.entries.contains_key("dead"));
    assert!(!reg.entries.contains_key("stale"));
    // 0 disables the failure rule: it must not wipe the whole registry every
    // sweep (0 means "off" in the other settings too)
    let mut reg = crate::registry::Registry::default();
    for (k, fails) in [("a", 0), ("b", 5)] {
        reg.entries.insert(
            k.into(),
            crate::registry::Entry {
                fails,
                last_epoch: now,
                ..Default::default()
            },
        );
    }
    assert_eq!(reg.prune(30, 0, now), 0);
    assert_eq!(reg.entries.len(), 2);
    // keep_days 0 is off too: it must not delete everything tested before
    assert_eq!(reg.prune(0, 100, now), 0);
    assert_eq!(reg.entries.len(), 2);
}

#[test]
fn atomic_write_round_trip() {
    let dir = temp_dir("subd_atomic_test");
    let p = dir.join("state.json");
    crate::fsutil::write_atomic(&p, b"hello").unwrap();
    assert_eq!(std::fs::read_to_string(&p).unwrap(), "hello");
    crate::fsutil::write_atomic(&p, b"world").unwrap();
    assert_eq!(std::fs::read_to_string(&p).unwrap(), "world");
    // no temp file stays behind
    let names: Vec<String> = std::fs::read_dir(&dir)
        .unwrap()
        .flatten()
        .map(|e| e.file_name().to_string_lossy().into_owned())
        .collect();
    assert_eq!(names, ["state.json"], "{names:?}");
}

// ---------------------------------------------------------------------------
// regression tests: HTTP surface, auth fail-closed, state durability, probes

/// A per-process temp path: two concurrent `cargo test` runs (local + CI, two
/// worktrees) must not delete each other's fixtures.
fn temp_path(name: &str) -> std::path::PathBuf {
    std::env::temp_dir().join(format!("{name}-{}", std::process::id()))
}

fn temp_dir(name: &str) -> std::path::PathBuf {
    let dir = temp_path(name);
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

/// Accept one connection with a deadline, so a regression fails the test
/// instead of hanging the suite.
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

fn test_cfg(
    dir: &std::path::Path,
    token: Option<&str>,
    allowed: &[&str],
) -> crate::server::ServerCfg {
    let mut formats = std::collections::BTreeMap::new();
    for f in ["json", "b64", "clash", "singbox"] {
        formats.insert(f.to_string(), vec![f.to_string()]);
    }
    crate::server::ServerCfg {
        listen: "127.0.0.1:0".into(),
        data_dir: dir.to_string_lossy().into_owned(),
        token: token.map(str::to_string),
        formats,
        allowed: std::sync::Arc::new(std::sync::RwLock::new(
            allowed.iter().map(|s| s.to_string()).collect(),
        )),
        cache: Default::default(),
    }
}

/// One request over loopback against a one-shot server instance.
fn http_once(cfg: crate::server::ServerCfg, raw: &str) -> String {
    use std::io::{Read, Write};
    let listener = crate::server::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    let t = std::thread::spawn(move || {
        let (stream, _) = listener.accept().unwrap();
        crate::server::handle(stream, &cfg);
    });
    let mut c = std::net::TcpStream::connect(addr).unwrap();
    c.set_read_timeout(Some(std::time::Duration::from_secs(10)))
        .unwrap();
    c.write_all(raw.as_bytes()).unwrap();
    let mut out = String::new();
    c.read_to_string(&mut out).unwrap();
    t.join().unwrap();
    out
}

#[test]
fn http_never_serves_files_outside_the_collection_allowlist() {
    let dir = temp_dir("subd_test_http_allow");
    std::fs::write(
        dir.join("registry.json"),
        r#"{"secret-uuid@host:443":{"wins":1}}"#,
    )
    .unwrap();
    std::fs::write(
        dir.join("pool.json"),
        r#"[{"type":"vless","server":"h","port":443}]"#,
    )
    .unwrap();
    std::fs::write(
        dir.join("main.json"),
        r#"[{"type":"vless","server":"h.com","port":443,"name":"n"}]"#,
    )
    .unwrap();
    let cfg = test_cfg(&dir, None, &["main"]);
    for name in ["registry", "pool", "main.2026-01-01T00-00-00Z"] {
        let resp = http_once(
            cfg.clone(),
            &format!("GET /share/{name}?target=json HTTP/1.1\r\nHost: x\r\n\r\n"),
        );
        assert!(resp.starts_with("HTTP/1.1 404"), "{name}: {resp}");
        assert!(!resp.contains("secret-uuid"), "{name}: {resp}");
    }
    let ok = http_once(
        cfg,
        "GET /share/col/main?target=json HTTP/1.1\r\nHost: x\r\n\r\n",
    );
    assert!(ok.starts_with("HTTP/1.1 200"), "{ok}");
    assert!(ok.contains("\"name\":\"n\""), "{ok}");
}

#[test]
fn dedup_merges_missing_metadata() {
    let a = parse::parse_link("vless://u@h.com:443?security=tls&sni=a.com#first").unwrap();
    let b =
        parse::parse_link("vless://u@h.com:443?security=tls&sni=b.com&type=ws&path=%2Fw#second")
            .unwrap();
    let out = crate::engine::dedup_pool(vec![a, b]);
    assert_eq!(out.len(), 1);
    assert_eq!(out[0].sni.as_deref(), Some("a.com"), "first value wins");
    assert_eq!(
        out[0].ws.as_ref().map(|w| w.path.as_str()),
        Some("/w"),
        "missing metadata is filled from the duplicate"
    );
    assert_eq!(out[0].name.as_deref(), Some("first"));
}

#[test]
fn reserved_data_files_are_never_served_even_if_configured() {
    let dir = temp_dir("subd_test_http_reserved");
    std::fs::write(dir.join("registry.json"), r#"{"secret-uuid@host:443":{}}"#).unwrap();
    // even a config that names a collection after a private file cannot serve it
    for name in ["registry", "Registry"] {
        let cfg = test_cfg(&dir, None, &[name]);
        let resp = http_once(
            cfg,
            &format!("GET /share/{name}?target=json HTTP/1.1\r\nHost: x\r\n\r\n"),
        );
        assert!(resp.starts_with("HTTP/1.1 404"), "{name}: {resp}");
        assert!(!resp.contains("secret-uuid"), "{name}: {resp}");
    }
}

#[test]
fn http_request_split_across_reads_is_handled() {
    use std::io::{Read, Write};
    let dir = temp_dir("subd_test_http_split");
    std::fs::write(dir.join("main.json"), "[]").unwrap();
    let cfg = test_cfg(&dir, None, &["main"]);
    let listener = crate::server::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    let t = std::thread::spawn(move || {
        let (stream, _) = listener.accept().unwrap();
        crate::server::handle(stream, &cfg);
    });
    let mut c = std::net::TcpStream::connect(addr).unwrap();
    c.set_read_timeout(Some(std::time::Duration::from_secs(10)))
        .unwrap();
    // the name itself is split over two writes/TCP segments
    c.write_all(b"GET /share/col/ma").unwrap();
    c.flush().unwrap();
    std::thread::sleep(std::time::Duration::from_millis(50));
    c.write_all(b"in HTTP/1.1\r\nHost: x\r\nUser-Agent: b64\r\n\r\n")
        .unwrap();
    let mut out = String::new();
    c.read_to_string(&mut out).unwrap();
    t.join().unwrap();
    assert!(out.starts_with("HTTP/1.1 200"), "{out}");
}

#[test]
fn reserved_collection_names_are_rejected() {
    let reserved = crate::config::CollectionCfg {
        name: "registry".into(),
        ..Default::default()
    };
    assert!(reserved.name_problem().is_some());
    // the filesystem may be case-insensitive: Registry.json is registry.json
    for name in ["Registry", "REGISTRY", "Pool", "Report"] {
        let col = crate::config::CollectionCfg {
            name: name.into(),
            ..Default::default()
        };
        assert!(col.name_problem().is_some(), "{name} accepted");
    }
    // Windows device names are not usable as files (Win32 drops the trailing
    // space of the stem: "NUL .json" opens the NUL device)
    for name in [
        "con",
        "NUL",
        "com1",
        "Lpt9",
        "con.json",
        "NUL .json",
        "con .x",
    ] {
        let col = crate::config::CollectionCfg {
            name: name.into(),
            ..Default::default()
        };
        assert!(col.name_problem().is_some(), "{name} accepted");
    }
    // internal data-dir files are never backed up: an artifact with such a
    // name would silently vanish from every backup (cfg_ is also cleaned up)
    for name in [".hidden", "cfg_probe", "manifest"] {
        let col = crate::config::CollectionCfg {
            name: name.into(),
            ..Default::default()
        };
        assert!(col.name_problem().is_some(), "{name} accepted");
    }
    for name in ["console", "com10", "main", "café #1", "cfg", "manifesto"] {
        let col = crate::config::CollectionCfg {
            name: name.into(),
            ..Default::default()
        };
        assert!(col.name_problem().is_none(), "{name} rejected");
    }
    // Win32 forbids these characters in file names
    for name in ["a?b", "a*b", "a|b", "a\"b", "a<b", "a>b"] {
        let col = crate::config::CollectionCfg {
            name: name.into(),
            ..Default::default()
        };
        assert!(col.name_problem().is_some(), "{name} accepted");
    }
    let separator = crate::config::CollectionCfg {
        name: "a/b".into(),
        ..Default::default()
    };
    assert!(separator.name_problem().is_some());
    let dots = crate::config::CollectionCfg {
        name: "a..b".into(),
        ..Default::default()
    };
    assert!(dots.name_problem().is_some());
    // would be mistaken for the history file of collection "a" (also with a
    // lowercase t/z: one file on a case-insensitive filesystem)
    for name in ["a.2026-12-22T00-00-00Z", "a.2026-12-22t00-00-00z"] {
        let history_like = crate::config::CollectionCfg {
            name: name.into(),
            ..Default::default()
        };
        assert!(history_like.name_problem().is_some(), "{name}");
    }
}

#[test]
fn http_allowed_collections_can_be_reloaded() {
    let dir = temp_dir("subd_test_http_reload");
    std::fs::write(dir.join("main.json"), "[]").unwrap();
    std::fs::write(dir.join("extra.json"), "[]").unwrap();
    let cfg = test_cfg(&dir, None, &["main"]);
    let before = http_once(cfg.clone(), "GET /share/extra HTTP/1.1\r\nHost: x\r\n\r\n");
    assert!(before.starts_with("HTTP/1.1 404"), "{before}");
    // as `run` does after reloading the config
    *cfg.allowed.write().unwrap() = vec!["main".into(), "extra".into()];
    let after = http_once(cfg, "GET /share/extra HTTP/1.1\r\nHost: x\r\n\r\n");
    assert!(after.starts_with("HTTP/1.1 200"), "{after}");
}

#[test]
fn rendered_artifacts_are_cached_by_content() {
    let dir = temp_dir("subd_test_http_cache");
    std::fs::write(
        dir.join("main.json"),
        r#"[{"type":"vless","server":"h.com","port":443,"uuid":"u","tls":true,"name":"n"}]"#,
    )
    .unwrap();
    let cfg = test_cfg(&dir, None, &["main"]);
    let cache = std::sync::Arc::clone(&cfg.cache);
    let req = "GET /share/main?target=clash HTTP/1.1\r\nHost: x\r\n\r\n";
    let first = http_once(cfg.clone(), req);
    assert!(first.starts_with("HTTP/1.1 200"), "{first}");
    assert_eq!(cache.lock().unwrap().len(), 1);
    let stored = cache
        .lock()
        .unwrap()
        .values()
        .next()
        .cloned()
        .expect("nothing cached");
    // a second identical request is a hit: the same body, not rebuilt
    let again = http_once(cfg.clone(), req);
    assert_eq!(first, again);
    assert_eq!(cache.lock().unwrap().len(), 1);
    assert!(
        std::sync::Arc::ptr_eq(&stored, cache.lock().unwrap().values().next().unwrap()),
        "the cached body was rebuilt instead of reused"
    );
    // a changed artifact is a new representation, never a stale hit
    std::fs::write(
        dir.join("main.json"),
        r#"[{"type":"vless","server":"other.com","port":443,"uuid":"u","tls":true,"name":"n"}]"#,
    )
    .unwrap();
    let changed = http_once(cfg, req);
    assert!(changed.contains("other.com"), "{changed}");
    assert!(!changed.contains("h.com"), "{changed}");
    assert_eq!(cache.lock().unwrap().len(), 2);
}

#[test]
fn http_index_lists_collections_and_escapes_names() {
    let dir = temp_dir("subd_test_http_index");
    let cfg = test_cfg(&dir, None, &["main", "<script>"]);
    let resp = http_once(cfg, "GET / HTTP/1.1\r\nHost: x\r\n\r\n");
    assert!(resp.starts_with("HTTP/1.1 200"), "{resp}");
    assert!(resp.contains("text/html"), "{resp}");
    assert!(resp.contains("/share/col/main"), "{resp}");
    assert!(resp.contains("&lt;script&gt;"), "{resp}");
    assert!(!resp.contains("<script>"), "{resp}");
    assert!(
        resp.contains("/health") && resp.contains("/metrics"),
        "{resp}"
    );
    // with a token, names are only listed to an authorized client
    let cfg = test_cfg(&dir, Some("tok"), &["main"]);
    let anon = http_once(cfg.clone(), "GET / HTTP/1.1\r\nHost: x\r\n\r\n");
    assert!(!anon.contains("/share/col/main"), "{anon}");
    assert!(anon.contains("token required"), "{anon}");
    let auth = http_once(cfg, "GET /?token=tok HTTP/1.1\r\nHost: x\r\n\r\n");
    assert!(auth.contains("/share/col/main"), "{auth}");
}

#[test]
fn unsafe_artifact_names_are_never_served() {
    // shared by the index page and the request path: a device name would open
    // the console instead of a file
    assert!(!crate::server::is_safe_name("CON"));
    assert!(!crate::server::is_safe_name("nul.json"));
    assert!(!crate::server::is_safe_name("registry"));
    assert!(!crate::server::is_safe_name("a/b"));
    assert!(!crate::server::is_safe_name(""));
    assert!(crate::server::is_safe_name("café #1"));
}

#[test]
fn http_encoded_collection_names_are_served_and_linked() {
    let dir = temp_dir("subd_test_http_encoded");
    let name = "café #1";
    std::fs::write(
        dir.join(format!("{name}.json")),
        r#"[{"type":"vless","server":"h.com","port":443}]"#,
    )
    .unwrap();
    // '%' and '+' must round trip exactly once
    let tricky = "a%2Bb+c";
    std::fs::write(dir.join(format!("{tricky}.json")), "[]").unwrap();
    // a name that is only dangerous after decoding (it contains a separator)
    let sep = "a%2Fb";
    std::fs::write(dir.join(format!("{sep}.json")), "[]").unwrap();
    let cfg = test_cfg(&dir, None, &[name, tricky, sep]);
    // the index links the percent-encoded names
    let resp = http_once(cfg.clone(), "GET / HTTP/1.1\r\nHost: x\r\n\r\n");
    assert!(resp.contains("/share/col/caf%C3%A9%20%231"), "{resp}");
    assert!(resp.contains("/share/col/a%252Bb%2Bc"), "{resp}");
    // and the encoded path is decoded back to the artifact
    let resp = http_once(
        cfg.clone(),
        "GET /share/col/caf%C3%A9%20%231?target=json HTTP/1.1\r\nHost: x\r\n\r\n",
    );
    assert!(resp.starts_with("HTTP/1.1 200"), "{resp}");
    assert!(resp.contains("h.com"), "{resp}");
    // '+' stays '+' and '%' is decoded exactly once
    let resp = http_once(
        cfg.clone(),
        "GET /share/col/a%252Bb%2Bc?target=json HTTP/1.1\r\nHost: x\r\n\r\n",
    );
    assert!(resp.starts_with("HTTP/1.1 200"), "{resp}");
    // a double-encoded space is a different (unknown) name
    let resp = http_once(
        cfg.clone(),
        "GET /share/col/caf%C3%A9%25201 HTTP/1.1\r\nHost: x\r\n\r\n",
    );
    assert!(resp.starts_with("HTTP/1.1 404"), "{resp}");
    // a separator hidden by encoding is rejected after decoding: the literal
    // name is in the allowlist, so without decoding this would be a 200
    let resp = http_once(
        cfg.clone(),
        "GET /share/col/a%2Fb HTTP/1.1\r\nHost: x\r\n\r\n",
    );
    assert!(resp.starts_with("HTTP/1.1 404"), "{resp}");
    // a NUL would truncate the path in Win32 APIs and serve registry.json
    // (which exists and is in the allowlist under that name): never 200
    std::fs::write(dir.join("registry.json"), r#"{"secret":"x"}"#).unwrap();
    let nul_cfg = test_cfg(&dir, None, &["registry\u{0}x"]);
    let resp = http_once(
        nul_cfg,
        "GET /share/col/registry%00x?target=json HTTP/1.1\r\nHost: x\r\n\r\n",
    );
    assert!(resp.starts_with("HTTP/1.1 404"), "{resp}");
    assert!(!resp.contains("secret"), "{resp}");
    // HEAD sends the headers and no body
    let resp = http_once(
        cfg,
        "HEAD /share/col/caf%C3%A9%20%231 HTTP/1.1\r\nHost: x\r\n\r\n",
    );
    assert!(resp.starts_with("HTTP/1.1 200"), "{resp}");
    assert!(!resp.contains("h.com"), "{resp}");
}

#[test]
fn target_is_independent_of_the_ua_map() {
    let dir = temp_dir("subd_test_http_target");
    std::fs::write(
        dir.join("main.json"),
        r#"[{"type":"vless","server":"h.com","port":443}]"#,
    )
    .unwrap();
    let mut cfg = test_cfg(&dir, None, &["main"]);
    // formats only routes User-Agents: the explicit target is still honoured
    cfg.formats.clear();
    cfg.formats.insert("b64".into(), vec!["curl".into()]);
    let resp = http_once(
        cfg.clone(),
        "GET /share/main?target=json HTTP/1.1\r\nHost: x\r\n\r\n",
    );
    assert!(resp.starts_with("HTTP/1.1 200"), "{resp}");
    assert!(resp.contains("h.com"), "{resp}");
    // an unknown target still falls back to b64
    let resp = http_once(
        cfg,
        "GET /share/main?target=nope HTTP/1.1\r\nHost: x\r\n\r\n",
    );
    assert!(resp.starts_with("HTTP/1.1 200"), "{resp}");
    assert!(resp.contains("text/plain"), "{resp}");
}

#[test]
fn http_encoded_name_with_token() {
    let dir = temp_dir("subd_test_http_encoded_token");
    let name = "café #1";
    std::fs::write(dir.join(format!("{name}.json")), "[]").unwrap();
    let cfg = test_cfg(&dir, Some("tok"), &[name]);
    let path = "/share/col/caf%C3%A9%20%231";
    // without the token the encoded name is a 404 like any other
    let resp = http_once(
        cfg.clone(),
        &format!("GET {path} HTTP/1.1\r\nHost: x\r\n\r\n"),
    );
    assert!(resp.starts_with("HTTP/1.1 404"), "{resp}");
    let resp = http_once(
        cfg.clone(),
        &format!("GET {path}?token=wrong HTTP/1.1\r\nHost: x\r\n\r\n"),
    );
    assert!(resp.starts_with("HTTP/1.1 404"), "{resp}");
    // encoded name and the token together authorize it, and the body is the
    // artifact (not just an empty 200)
    let resp = http_once(
        cfg.clone(),
        &format!("GET {path}?target=json&token=tok HTTP/1.1\r\nHost: x\r\n\r\n"),
    );
    assert!(resp.starts_with("HTTP/1.1 200"), "{resp}");
    assert!(resp.ends_with("[]"), "{resp}");
    // HEAD gets the status and no body
    let resp = http_once(
        cfg.clone(),
        &format!("HEAD {path}?token=tok HTTP/1.1\r\nHost: x\r\n\r\n"),
    );
    assert!(resp.starts_with("HTTP/1.1 200"), "{resp}");
    assert!(!resp.ends_with("[]"), "{resp}");
    // the index links exactly that
    let resp = http_once(cfg, "GET /?token=tok HTTP/1.1\r\nHost: x\r\n\r\n");
    assert!(
        resp.contains("/share/col/caf%C3%A9%20%231?token=tok"),
        "{resp}"
    );
    // a token that itself needs encoding works with the encoded name
    let cfg = test_cfg(&dir, Some("a+b&c"), &[name]);
    let resp = http_once(
        cfg.clone(),
        &format!("GET {path}?token=a%2Bb%26c HTTP/1.1\r\nHost: x\r\n\r\n"),
    );
    assert!(resp.starts_with("HTTP/1.1 200"), "{resp}");
    // ... and the raw form is a different token ('&' splits the query)
    let resp = http_once(
        cfg,
        &format!("GET {path}?token=a+b&c HTTP/1.1\r\nHost: x\r\n\r\n"),
    );
    assert!(resp.starts_with("HTTP/1.1 404"), "{resp}");
}

#[test]
fn http_requires_the_configured_token() {
    let dir = temp_dir("subd_test_http_token");
    std::fs::write(dir.join("main.json"), "[]").unwrap();
    let cfg = test_cfg(&dir, Some("s3cret"), &["main"]);
    let no = http_once(cfg.clone(), "GET /share/main HTTP/1.1\r\nHost: x\r\n\r\n");
    assert!(no.starts_with("HTTP/1.1 404"), "{no}");
    let bad = http_once(
        cfg.clone(),
        "GET /share/main?token=nope HTTP/1.1\r\nHost: x\r\n\r\n",
    );
    assert!(bad.starts_with("HTTP/1.1 404"), "{bad}");
    let ok = http_once(
        cfg,
        "GET /share/main?token=s3cret HTTP/1.1\r\nHost: x\r\n\r\n",
    );
    assert!(ok.starts_with("HTTP/1.1 200"), "{ok}");
}

#[test]
fn http_refuses_an_empty_configured_token() {
    let dir = temp_dir("subd_test_http_empty_token");
    std::fs::write(dir.join("main.json"), "[]").unwrap();
    let cfg = test_cfg(&dir, Some(""), &["main"]);
    let resp = http_once(cfg, "GET /share/main?token= HTTP/1.1\r\nHost: x\r\n\r\n");
    assert!(resp.starts_with("HTTP/1.1 503"), "{resp}");
}

#[test]
fn token_compare_is_exact() {
    assert!(crate::server::token_eq("abc", "abc"));
    assert!(!crate::server::token_eq("abc", "abd"));
    assert!(!crate::server::token_eq("abc", "ab"));
    assert!(!crate::server::token_eq("", "a"));
    assert!(crate::server::token_eq("", ""));
}

#[test]
fn http_head_has_headers_but_no_body() {
    let dir = temp_dir("subd_test_http_head");
    let cfg = test_cfg(&dir, None, &["main"]);
    let resp = http_once(cfg, "HEAD /health HTTP/1.1\r\nHost: x\r\n\r\n");
    assert!(resp.starts_with("HTTP/1.1 200"), "{resp}");
    assert!(resp.contains("Content-Length: 2"), "{resp}");
    assert!(resp.ends_with("\r\n\r\n"), "{resp:?}");
}

#[test]
fn http_revalidates_artifacts_with_etag() {
    let dir = temp_dir("subd_test_http_etag");
    std::fs::write(dir.join("main.json"), "[]").unwrap();
    let cfg = test_cfg(&dir, None, &["main"]);
    let get = |cfg: crate::server::ServerCfg, req: &str| http_once(cfg, req);
    let first = get(
        cfg.clone(),
        "GET /share/main?target=json HTTP/1.1\r\nHost: x\r\n\r\n",
    );
    let tag = first
        .lines()
        .find_map(|l| l.strip_prefix("ETag: "))
        .expect("etag header")
        .to_string();
    assert!(
        first.contains("Cache-Control: private, no-cache"),
        "{first}"
    );
    assert!(first.contains("Vary: User-Agent"), "{first}");
    let second = get(
        cfg.clone(),
        &format!("GET /share/main?target=json HTTP/1.1\r\nHost: x\r\nIf-None-Match: {tag}\r\n\r\n"),
    );
    assert!(second.starts_with("HTTP/1.1 304"), "{second}");
    assert!(
        second.ends_with("\r\n\r\n"),
        "304 must have no body: {second:?}"
    );
    // a 304 carries the same validators as the 200
    assert!(second.contains("ETag:"), "{second}");
    assert!(second.contains("Vary: User-Agent"), "{second}");
    assert!(
        second.contains("Cache-Control: private, no-cache"),
        "{second}"
    );
    // a weak validator and `*` match too
    let weak = get(
        cfg.clone(),
        &format!(
            "GET /share/main?target=json HTTP/1.1\r\nHost: x\r\nIf-None-Match: W/{tag}\r\n\r\n"
        ),
    );
    assert!(weak.starts_with("HTTP/1.1 304"), "{weak}");
    let star = get(
        cfg.clone(),
        "GET /share/main HTTP/1.1\r\nHost: x\r\nIf-None-Match: *\r\n\r\n",
    );
    assert!(star.starts_with("HTTP/1.1 304"), "{star}");
    // the same tag must not validate a different representation (format)
    let clash = get(
        cfg.clone(),
        &format!(
            "GET /share/main?target=clash HTTP/1.1\r\nHost: x\r\nIf-None-Match: {tag}\r\n\r\n"
        ),
    );
    assert!(clash.starts_with("HTTP/1.1 200"), "{clash}");
    // the auth check stays before the 304: no token, no shortcut
    let tokened = test_cfg(&dir, Some("tok"), &["main"]);
    let no_token = get(
        tokened.clone(),
        &format!("GET /share/main?target=json HTTP/1.1\r\nHost: x\r\nIf-None-Match: {tag}\r\n\r\n"),
    );
    assert!(no_token.starts_with("HTTP/1.1 404"), "{no_token}");
    // content change -> new tag -> 200
    std::fs::write(
        dir.join("main.json"),
        r#"[{"type":"vless","server":"h.com","port":443}]"#,
    )
    .unwrap();
    let changed = get(
        cfg,
        &format!("GET /share/main?target=json HTTP/1.1\r\nHost: x\r\nIf-None-Match: {tag}\r\n\r\n"),
    );
    assert!(changed.starts_with("HTTP/1.1 200"), "{changed}");
}

#[test]
fn metrics_labels_are_escaped() {
    let dir = temp_dir("subd_test_metrics_escape");
    std::fs::write(dir.join("report.json"), r#"{"services": {"a\"b\\c": 1}}"#).unwrap();
    let text = crate::metrics::render(&dir);
    assert!(
        text.contains(r#"subd_service_nodes{service="a\"b\\c"} 1"#),
        "{text}"
    );
}

#[test]
fn atomic_write_errors_on_missing_directory() {
    let p = std::env::temp_dir()
        .join("subd_missing_dir_xyz")
        .join("state.json");
    assert!(crate::fsutil::write_atomic(&p, b"x").is_err());
}

#[test]
fn flag_rejects_non_country_codes() {
    assert_eq!(crate::check::flag(""), "?");
    assert_eq!(crate::check::flag("USA"), "?");
    assert_eq!(crate::check::flag("de"), "🇩🇪");
}

#[test]
fn vmess_accepts_a_numeric_port() {
    let body = r#"{"v":"2","ps":"n","add":"h.com","port":8443,"id":"u","aid":"0","net":"tcp"}"#;
    let link = format!("vmess://{}", parse::b64_encode(body));
    let p = parse::parse_link(&link).unwrap();
    assert_eq!(p.port, 8443);
}

#[test]
fn http_if_none_match_is_case_insensitive_and_listed() {
    let dir = temp_dir("subd_test_http_inm");
    std::fs::write(dir.join("main.json"), "[]").unwrap();
    let cfg = test_cfg(&dir, None, &["main"]);
    let first = http_once(
        cfg.clone(),
        "GET /share/main?target=json HTTP/1.1\r\nHost: x\r\n\r\n",
    );
    let tag = first
        .lines()
        .find_map(|l| l.strip_prefix("ETag: "))
        .unwrap()
        .to_string();
    // lowercase header name and the tag in a comma-separated list
    let second = http_once(
        cfg,
        &format!(
            "GET /share/main?target=json HTTP/1.1\r\nHost: x\r\nif-none-match: \"other\", {tag}\r\n\r\n"
        ),
    );
    assert!(second.starts_with("HTTP/1.1 304"), "{second}");
}

#[test]
fn connection_slots_are_released_on_drop() {
    let live = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let mut slots = Vec::new();
    for _ in 0..crate::server::MAX_CONNECTIONS {
        slots.push(crate::server::take_slot(&live).expect("slot"));
    }
    assert!(crate::server::take_slot(&live).is_none());
    slots.pop(); // dropping the guard must release the slot
    assert!(crate::server::take_slot(&live).is_some());
}

#[test]
fn serve_until_stops_when_asked() {
    use std::sync::Arc;
    use std::sync::atomic::{AtomicBool, Ordering};
    let dir = temp_dir("subd_test_serve_stop");
    let listener = crate::server::bind("127.0.0.1:0").unwrap();
    let stop = Arc::new(AtomicBool::new(false));
    let stop_thread = Arc::clone(&stop);
    let cfg = test_cfg(&dir, None, &["main"]);
    let (tx, rx) = std::sync::mpsc::channel();
    let t = std::thread::spawn(move || {
        crate::server::serve_until(listener, cfg, &stop_thread);
        tx.send(()).unwrap();
    });
    std::thread::sleep(std::time::Duration::from_millis(150));
    stop.store(true, Ordering::SeqCst);
    rx.recv_timeout(std::time::Duration::from_secs(5))
        .expect("server did not stop");
    t.join().unwrap();
}

#[test]
fn serve_until_serves_reloaded_collections() {
    use std::io::{Read, Write};
    use std::sync::Arc;
    use std::sync::atomic::{AtomicBool, Ordering};
    let dir = temp_dir("subd_test_serve_reload");
    std::fs::write(dir.join("main.json"), "[]").unwrap();
    std::fs::write(dir.join("extra.json"), "[]").unwrap();
    let listener = crate::server::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    let cfg = test_cfg(&dir, None, &["main"]);
    let allowed = cfg.allowed.clone();
    let stop = Arc::new(AtomicBool::new(false));
    let stop_thread = Arc::clone(&stop);
    let t = std::thread::spawn(move || crate::server::serve_until(listener, cfg, &stop_thread));
    let get = |req: &str| {
        let mut c = std::net::TcpStream::connect(addr).unwrap();
        c.set_read_timeout(Some(std::time::Duration::from_secs(10)))
            .unwrap();
        c.write_all(req.as_bytes()).unwrap();
        let mut out = String::new();
        c.read_to_string(&mut out).unwrap();
        out
    };
    let before = get("GET /share/extra HTTP/1.1\r\nHost: x\r\n\r\n");
    assert!(before.starts_with("HTTP/1.1 404"), "{before}");
    // what `run` does after reloading the config
    *allowed.write().unwrap() = vec!["main".into(), "extra".into()];
    let after = get("GET /share/extra HTTP/1.1\r\nHost: x\r\n\r\n");
    assert!(after.starts_with("HTTP/1.1 200"), "{after}");
    stop.store(true, Ordering::SeqCst);
    t.join().unwrap();
}

#[test]
fn bind_reports_a_busy_port() {
    let listener = crate::server::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    assert!(crate::server::bind(&addr.to_string()).is_err());
}

#[test]
fn token_reads_fail_closed() {
    use crate::config::{Config, read_token};
    let dir = temp_dir("subd_test_token");
    let mut cfg: Config = serde_json::from_str(r#"{"sources":[]}"#).unwrap();
    assert_eq!(read_token(&cfg).unwrap(), None);
    cfg.token_file = Some(dir.join("missing").to_string_lossy().into_owned());
    assert!(
        read_token(&cfg).is_err(),
        "missing token file must not mean public"
    );
    let p = dir.join("token");
    std::fs::write(&p, "  \n").unwrap();
    cfg.token_file = Some(p.to_string_lossy().into_owned());
    assert!(
        read_token(&cfg).is_err(),
        "empty token file must not mean public"
    );
    std::fs::write(&p, " abc \n").unwrap();
    assert_eq!(read_token(&cfg).unwrap().as_deref(), Some("abc"));
}

#[test]
fn registry_corrupt_file_is_an_error() {
    let dir = temp_dir("subd_test_reg_corrupt");
    let path = dir.join("registry.json");
    std::fs::write(&path, "{not json").unwrap();
    assert!(crate::registry::Registry::load(&path).is_err());
    std::fs::write(&path, "[1,2,3]").unwrap();
    assert!(crate::registry::Registry::load(&path).is_err());
    // a missing file is simply an empty registry
    assert!(
        crate::registry::Registry::load(&dir.join("nope.json"))
            .unwrap()
            .entries
            .is_empty()
    );
}

#[test]
fn registry_preserves_entries_it_cannot_parse() {
    let dir = temp_dir("subd_test_reg_raw");
    let path = dir.join("registry.json");
    std::fs::write(&path, r#"{"_schema":2,"good":{"wins":1},"future":42}"#).unwrap();
    let reg = crate::registry::Registry::load(&path).unwrap();
    assert_eq!(reg.entries.len(), 1);
    reg.save(&path).unwrap();
    let raw: serde_json::Value =
        serde_json::from_str(&std::fs::read_to_string(&path).unwrap()).unwrap();
    assert_eq!(raw["future"], 42, "unknown entry was destroyed: {raw}");
    assert_eq!(raw["good"]["wins"], 1);
}

#[test]
fn registry_preserves_unknown_fields_and_broken_geo() {
    let dir = temp_dir("subd_test_reg_fields");
    let path = dir.join("registry.json");
    std::fs::write(
        &path,
        r#"{"_schema":2,"u@h:443":{"wins":3,"future_field":7,"nested":{"a":1}},"_geo":{"1.2.3.4":"SE"}}"#,
    )
    .unwrap();
    let mut reg = crate::registry::Registry::load(&path).unwrap();
    reg.entries.get_mut("u@h:443").unwrap().fails = 1;
    reg.save(&path).unwrap();
    let raw: serde_json::Value =
        serde_json::from_str(&std::fs::read_to_string(&path).unwrap()).unwrap();
    assert_eq!(raw["u@h:443"]["future_field"], 7, "{raw}");
    assert_eq!(raw["u@h:443"]["nested"]["a"], 1, "{raw}");
    assert_eq!(raw["u@h:443"]["fails"], 1);
    assert_eq!(raw["_geo"]["1.2.3.4"], "SE");

    // a _geo this version cannot read is kept while the cache stays empty
    std::fs::write(&path, r#"{"_geo":["broken"]}"#).unwrap();
    let reg = crate::registry::Registry::load(&path).unwrap();
    reg.save(&path).unwrap();
    let raw: serde_json::Value =
        serde_json::from_str(&std::fs::read_to_string(&path).unwrap()).unwrap();
    assert_eq!(raw["_geo"], serde_json::json!(["broken"]));
}

#[test]
fn registry_prune_survives_extreme_keep_days() {
    let mut reg = crate::registry::Registry::default();
    reg.entries.insert(
        "a".into(),
        crate::registry::Entry {
            last_epoch: 1,
            ..Default::default()
        },
    );
    // must not overflow/panic; a huge window keeps everything
    assert_eq!(reg.prune(u64::MAX, 100, 10), 0);
}

#[test]
fn probe_temp_file_is_private_and_removed() {
    let dir = temp_dir("subd_test_probe_tmp");
    let path = dir.join("cfg_1_2_3.json");
    {
        let tmp = crate::xray::TempPath(path.clone());
        crate::xray::write_private(&tmp.0, r#"{"id":"secret"}"#).unwrap();
        assert!(path.exists());
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(&path).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode, 0o600);
        }
    }
    assert!(!path.exists(), "probe config with credentials left behind");
}

#[test]
fn probe_cleanup_removes_only_own_files() {
    let dir = temp_dir("subd_test_probe_clean");
    std::fs::write(dir.join("cfg_12_0_0.json"), "x").unwrap();
    std::fs::write(dir.join("notes.json"), "x").unwrap();
    // zero max age: every matching file counts as stale
    crate::xray::cleanup_stale_probe_files(&dir.to_string_lossy(), std::time::Duration::ZERO);
    assert!(
        !dir.join("cfg_12_0_0.json").exists(),
        "stale probe config not removed"
    );
    assert!(dir.join("notes.json").exists(), "foreign file removed");
}

#[test]
fn worker_count_is_clamped() {
    let zero = crate::config::TestSettings {
        workers: 0,
        ..Default::default()
    };
    assert_eq!(zero.worker_count(), 1);
    let eight = crate::config::TestSettings {
        workers: 8,
        ..Default::default()
    };
    assert_eq!(eight.worker_count(), 8);
    let huge = crate::config::TestSettings {
        workers: 100_000,
        ..Default::default()
    };
    assert_eq!(huge.worker_count(), 64);
}

#[test]
fn probe_timeout_falls_back_to_the_default() {
    // curl --max-time 0 disables the timeout (measured against a silent
    // listener): the probe and the data lock would hang forever
    let zero = crate::config::TestSettings {
        timeout_sec: 0,
        ..Default::default()
    };
    assert_eq!(
        zero.probe_timeout(),
        crate::config::TestSettings::default().timeout_sec
    );
    let four = crate::config::TestSettings {
        timeout_sec: 4,
        ..Default::default()
    };
    assert_eq!(four.probe_timeout(), 4);
}

#[test]
fn ipv6_hosts_parse_and_round_trip() {
    let p = parse::parse_link("vless://u@[2001:db8::1]:8443?security=tls&sni=x.com#v6").unwrap();
    assert_eq!(p.server, "2001:db8::1");
    assert_eq!(p.port, 8443);
    let link = format::link(&p).unwrap();
    assert!(link.contains("@[2001:db8::1]:8443"), "{link}");
    let q = parse::parse_link(&link).unwrap();
    assert_eq!(q.ident(), p.ident());
    let ss = parse::parse_link("ss://YWVzLTEyOC1nY206cHc=@[::1]:8388#s").unwrap();
    assert_eq!(ss.server, "::1");
    assert_eq!(ss.port, 8388);
}

#[test]
fn atomic_write_replaces_a_file_open_for_reading() {
    // serve may hold the artifact open while check publishes a new one
    let dir = temp_dir("subd_test_atomic_open");
    let p = dir.join("state.json");
    std::fs::write(&p, b"old").unwrap();
    let held = std::fs::File::open(&p).unwrap();
    crate::fsutil::write_atomic(&p, b"new").expect("replace while a reader is open");
    drop(held);
    assert_eq!(std::fs::read_to_string(&p).unwrap(), "new");
}

#[test]
fn atomic_write_leaves_no_temp_file() {
    let dir = temp_dir("subd_test_atomic_tmp");
    let p = dir.join("state.json");
    crate::fsutil::write_atomic(&p, b"x").unwrap();
    let names: Vec<String> = std::fs::read_dir(&dir)
        .unwrap()
        .flatten()
        .map(|e| e.file_name().to_string_lossy().into_owned())
        .collect();
    assert_eq!(names, vec!["state.json".to_string()]);
}

#[test]
fn published_names_are_unique() {
    let mk = |u: &str, name: &str| {
        let mut p = parse::parse_link(&format!("vless://{u}@h.com:443?security=tls#n")).unwrap();
        p.name = Some(name.to_string());
        p
    };
    let mut items = vec![
        mk("u1", "DE | YouTube"),
        mk("u2", "DE | YouTube"),
        mk("u3", "DE | YouTube"),
        mk("u4", "NL | Telegram"),
    ];
    crate::check::unique_names(&mut items);
    let names: Vec<&str> = items
        .iter()
        .map(|p| p.name.as_deref().unwrap_or(""))
        .collect();
    assert_eq!(
        names,
        [
            "DE | YouTube",
            "DE | YouTube #2",
            "DE | YouTube #3",
            "NL | Telegram"
        ]
    );
    // a suffix can already be taken by another base name: the next free one
    // is used (the per-base counter must not hand out a used name)
    let mut items = vec![mk("u1", "a"), mk("u2", "a #2"), mk("u3", "a")];
    crate::check::unique_names(&mut items);
    let names: Vec<&str> = items
        .iter()
        .map(|p| p.name.as_deref().unwrap_or(""))
        .collect();
    assert_eq!(names, ["a", "a #2", "a #3"]);
}

#[test]
fn validate_reports_operational_problems() {
    use crate::config::Config;
    let dir = temp_dir("subd_test_validate");
    let path = dir.to_string_lossy().replace('\\', "/");
    let cfg: Config = serde_json::from_str(&format!(
        r#"{{"sources":[{{"name":"a","url":"https://a"}}],"data_dir":"{path}","listen":"127.0.0.1:0"}}"#
    ))
    .unwrap();
    assert_eq!(crate::engine::config_problems(&cfg), Vec::<String>::new());
    // a hostname is valid and must not be resolved (no network in validate)
    let host: Config = serde_json::from_str(&format!(
        r#"{{"sources":[{{"name":"a","url":"https://a"}}],"data_dir":"{path}","listen":"localhost:18081"}}"#
    ))
    .unwrap();
    assert_eq!(crate::engine::config_problems(&host), Vec::<String>::new());
    // the writability probe file is removed
    let leftovers: Vec<String> = std::fs::read_dir(&dir)
        .unwrap()
        .flatten()
        .map(|e| e.file_name().to_string_lossy().into_owned())
        .filter(|n| n.starts_with(".subd-validate"))
        .collect();
    assert!(leftovers.is_empty(), "{leftovers:?}");
    // a corrupt registry is caught before a sweep would overwrite it
    std::fs::write(dir.join("registry.json"), "{broken").unwrap();
    let p = crate::engine::config_problems(&cfg);
    assert!(p.iter().any(|m| m.contains("registry")), "{p:?}");
    std::fs::remove_file(dir.join("registry.json")).unwrap();
    // an unusable listen address and a zero probe timeout are reported
    let bad: Config = serde_json::from_str(&format!(
        r#"{{"sources":[{{"name":"a","url":"https://a"}}],"data_dir":"{path}","listen":"nope","test":{{"timeout_sec":0}}}}"#
    ))
    .unwrap();
    let p = crate::engine::config_problems(&bad);
    assert!(p.iter().any(|m| m.contains("listen")), "{p:?}");
    assert!(p.iter().any(|m| m.contains("timeout_sec")), "{p:?}");
}

#[test]
fn validate_flags_collection_filters_that_match_nothing() {
    use crate::config::Config;
    let dir = temp_dir("subd_test_validate_filters");
    let path = dir.to_string_lossy().replace('\\', "/");
    let cfg: Config = serde_json::from_str(&format!(
        r#"{{"sources":[{{"name":"a","url":"https://a","tags":["wl"]}}],"data_dir":"{path}",
             "collections":[{{"name":"c1","sources":["typo"]}},{{"name":"c2","tags":["nope"]}},
                            {{"name":"c3","sources":["a"],"tags":["wl"]}},
                            {{"name":"c4","sources":["a"],"tags":["nope"]}},
                            {{"name":"c5","tags":["wl"]}},
                            {{"name":"C3"}}]}}"#
    ))
    .unwrap();
    let p = crate::engine::config_problems(&cfg);
    assert!(
        p.iter().any(|m| m.contains("collection c1: no source")),
        "{p:?}"
    );
    assert!(
        p.iter().any(|m| m.contains("collection c2: no source")),
        "{p:?}"
    );
    // `includes` is OR: one matching filter is enough, so c4 is fine
    assert!(!p.iter().any(|m| m.contains("c4")), "{p:?}");
    // c3 itself is fine, but C3 duplicates it on a case-insensitive fs
    assert!(p.iter().any(|m| m.contains("C3: duplicate")), "{p:?}");
    assert!(!p.iter().any(|m| m.contains("c3:")), "{p:?}");
    // tag-only and source-only matches are both valid
    assert!(!p.iter().any(|m| m.contains("c5")), "{p:?}");
}

#[test]
fn validate_flags_duplicate_source_names() {
    use crate::config::Config;
    let cfg: Config = serde_json::from_str(
        r#"{"sources":[{"name":"a","url":"https://a"},{"name":"a","url":"https://b"}]}"#,
    )
    .unwrap();
    let p = crate::engine::config_problems(&cfg);
    assert!(p.iter().any(|m| m.contains("source a: duplicate")), "{p:?}");
}

#[test]
fn build_accepts_json_source_and_applies_policy() {
    use std::io::{Read, Write};
    let dir = temp_dir("subd_test_build_json");
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    let body = r#"[{"type":"vless","server":"h.com","port":443,"uuid":"u","tls":true},
                   {"type":"ss","server":"h2.com","port":8388,"cipher":"aes-128-gcm","password":"p"}]"#;
    let served = body.to_string();
    let t = std::thread::spawn(move || {
        let (mut s, _) = listener.accept().unwrap();
        let mut buf = [0u8; 2048];
        let _ = s.read(&mut buf);
        let resp = format!(
            "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
            served.len(),
            served
        );
        let _ = s.write_all(resp.as_bytes());
    });
    let cfg: crate::config::Config = serde_json::from_str(&format!(
        r#"{{"sources":[{{"name":"local","url":"http://127.0.0.1:{}/sub"}}],"data_dir":"{}"}}"#,
        addr.port(),
        dir.to_string_lossy().replace('\\', "/")
    ))
    .unwrap();
    crate::engine::build(&cfg).unwrap();
    t.join().unwrap();
    let pool: Vec<crate::model::Proxy> =
        serde_json::from_str(&std::fs::read_to_string(dir.join("pool.json")).unwrap()).unwrap();
    // ss is plaintext -> dropped by the TLS policy; vless survives with its source
    assert_eq!(pool.len(), 1, "{pool:?}");
    assert_eq!(pool[0].source.as_deref(), Some("local"));
    let side: serde_json::Value =
        serde_json::from_str(&std::fs::read_to_string(dir.join("sources.json")).unwrap()).unwrap();
    assert_eq!(side["pool_unique"], 1);
    assert_eq!(side["sources"][0]["parsed"], 2);
    assert_eq!(side["sources"][0]["unique"], 1);
}

#[test]
fn check_records_failures_and_keeps_the_artifact_when_probes_fail() {
    use crate::config::Config;
    let dir = temp_dir("subd_test_check_fail");
    // an open loopback port: the TCP pre-check passes
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    let pool = format!(
        r#"[{{"type":"vless","server":"127.0.0.1","port":{port},"uuid":"u","tls":true}},
            {{"type":"vmess","server":"127.0.0.1","port":{port},"uuid":"u2","tls":true,"network":"http1","http-opts":{{"path":"/","host":""}}}}]"#
    );
    std::fs::write(dir.join("pool.json"), pool).unwrap();
    std::fs::write(
        dir.join("all-open-whitelist.json"),
        r#"[{"type":"vless","server":"keep.me","port":443,"name":"old"}]"#,
    )
    .unwrap();
    // a file that passes the availability check but cannot run: the probe
    // fails, which is what this test needs to see
    let fake = dir.join("fake-xray.exe");
    std::fs::write(&fake, "").unwrap();
    let cfg: Config = serde_json::from_str(&format!(
        r#"{{"sources":[],"data_dir":"{}","test":{{"xray_bin":"{}","timeout_sec":1,"max_nodes":1}}}}"#,
        dir.to_string_lossy().replace('\\', "/"),
        fake.to_string_lossy().replace('\\', "/")
    ))
    .unwrap();
    let err = crate::check::check(&cfg).unwrap_err();
    assert!(err.contains("nothing published"), "{err}");
    // the sweep report is written even when nothing could be published, with
    // the outcome monitoring needs
    let report: serde_json::Value =
        serde_json::from_str(&std::fs::read_to_string(dir.join("report.json")).unwrap()).unwrap();
    assert_eq!(report["ok"], false);
    assert!(
        report["error"]
            .as_str()
            .unwrap()
            .contains("nothing published"),
        "{report}"
    );
    // a collection that kept its previous artifact is named
    assert!(
        report["collections_kept"]["all-open-whitelist"].is_string(),
        "{report}"
    );
    // the failed probe is remembered (and pruned later), not retried forever
    let reg = crate::registry::Registry::load(&dir.join("registry.json")).unwrap();
    // the HTTP/1.1 node cannot be probed by Xray: it is skipped, not counted
    // as a failure (only the vless node has a registry entry)
    assert_eq!(reg.entries.len(), 1, "{:?}", reg.entries);
    assert_eq!(reg.entries.values().next().map(|e| e.fails), Some(1));
    // the previous artifact is untouched
    let art = std::fs::read_to_string(dir.join("all-open-whitelist.json")).unwrap();
    assert!(art.contains("keep.me"), "{art}");
    drop(listener);
}

#[test]
fn only_nodes_with_a_working_service_are_published() {
    let res = |dead: bool, services: &[&str]| crate::xray::NodeResult {
        services: services.iter().map(|s| s.to_string()).collect(),
        main_exit: "1.2.3.4".into(),
        latency_ms: 5,
        dead,
    };
    let proxy = parse::parse_link(VLESS).unwrap();
    let current = std::collections::BTreeMap::new();
    let mut reg = crate::registry::Registry::default();
    let mut sink = crate::check::ProbeSink {
        reg: &mut reg,
        current: &current,
        up: Vec::new(),
        now: "2026-12-22T00:00:00Z".into(),
        epoch_now: 1,
    };
    // baseline only: the registry sees it, nothing is published
    sink.record("a", &proxy, &res(false, &[]));
    assert!(sink.up.is_empty());
    assert_eq!(sink.reg.entries["a"].wins, 1);
    // a working service publishes it
    sink.record("b", &proxy, &res(false, &["YouTube"]));
    assert_eq!(sink.up.len(), 1);
    assert_eq!(sink.up[0].0, "b");
    // a dead node is a failure, never published
    sink.record("c", &proxy, &res(true, &[]));
    assert_eq!(sink.up.len(), 1);
    assert_eq!(sink.reg.entries["c"].fails, 1);
    // ... and it clears the last success's numbers: they would read as current
    sink.record("d", &proxy, &res(false, &["YouTube"]));
    assert_eq!(sink.reg.entries["d"].latency, 5);
    assert!(sink.reg.entries["d"].routing.is_some());
    sink.record("d", &proxy, &res(true, &[]));
    assert_eq!(sink.reg.entries["d"].fails, 1);
    assert_eq!(sink.reg.entries["d"].latency, 0);
    assert!(sink.reg.entries["d"].routing.is_none());
}

#[test]
fn check_aborts_without_the_xray_binary() {
    use crate::config::Config;
    let dir = temp_dir("subd_test_check_no_xray");
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    std::fs::write(
        dir.join("pool.json"),
        format!(r#"[{{"type":"vless","server":"127.0.0.1","port":{port},"uuid":"u","tls":true}}]"#),
    )
    .unwrap();
    let cfg: Config = serde_json::from_str(&format!(
        r#"{{"sources":[],"data_dir":"{}","test":{{"xray_bin":"definitely-not-xray-xyz","timeout_sec":1}}}}"#,
        dir.to_string_lossy().replace('\\', "/")
    ))
    .unwrap();
    let err = crate::check::check(&cfg).unwrap_err();
    assert!(err.contains("xray binary not found"), "{err}");
    // the sweep aborted before probing: no node was marked dead
    let reg = crate::registry::Registry::load(&dir.join("registry.json")).unwrap();
    assert!(reg.entries.is_empty());
    // monitoring sees the failure even though nothing was published
    let report: serde_json::Value =
        serde_json::from_str(&std::fs::read_to_string(dir.join("report.json")).unwrap()).unwrap();
    assert_eq!(report["ok"], false);
    assert!(
        report["error"]
            .as_str()
            .unwrap()
            .contains("xray binary not found"),
        "{report}"
    );
    drop(listener);
}

#[test]
fn publish_artifact_guards_history_and_unchanged() {
    use crate::check::{PublishOutcome, publish_artifact};
    let dir = temp_dir("subd_test_publish");
    let p = parse::parse_link(VLESS).unwrap();
    assert_eq!(
        publish_artifact(&dir, "main", vec![p.clone()], 0, 3, "2026-12-22T00-00-00Z"),
        Ok(PublishOutcome::Published(1))
    );
    let first = std::fs::read_to_string(dir.join("main.json")).unwrap();
    // a name that is not one plain file name is refused by the public API
    let err = publish_artifact(&dir, "../x", vec![p.clone()], 0, 3, "x").unwrap_err();
    assert!(err.contains(".."), "{err}");
    // identical content: no rewrite, no history
    assert_eq!(
        publish_artifact(&dir, "main", vec![p.clone()], 0, 3, "2026-12-22T00-00-01Z"),
        Ok(PublishOutcome::Unchanged)
    );
    assert!(crate::check::history_files(&dir, "main").is_empty());
    // a real change rotates the previous artifact into history
    let mut q = p.clone();
    q.name = Some("other".into());
    assert_eq!(
        publish_artifact(&dir, "main", vec![q], 0, 3, "2026-12-22T00-00-02Z"),
        Ok(PublishOutcome::Published(1))
    );
    let hist = crate::check::history_files(&dir, "main");
    assert_eq!(hist.len(), 1, "{hist:?}");
    // history holds the *previous* artifact, not the new one
    assert_eq!(std::fs::read_to_string(&hist[0].1).unwrap(), first);
    assert_ne!(
        std::fs::read_to_string(dir.join("main.json")).unwrap(),
        first
    );
    // empty result keeps the previous artifact
    assert_eq!(
        publish_artifact(&dir, "main", vec![], 0, 3, "x"),
        Ok(PublishOutcome::KeptEmpty)
    );
    // a collapse against a 100-node artifact is not published
    let many: Vec<serde_json::Value> = (0..100)
        .map(|i| {
            serde_json::json!({"type":"vless","server":format!("h{i}.com"),"port":443,"uuid":"u","tls":true})
        })
        .collect();
    std::fs::write(dir.join("big.json"), serde_json::to_string(&many).unwrap()).unwrap();
    assert_eq!(
        publish_artifact(&dir, "big", vec![p.clone()], 0, 3, "2026-12-22T00-00-03Z"),
        Ok(PublishOutcome::KeptShrunk { prev: 100, next: 1 })
    );
    // ... but the probe cap lowers the expectation: 1 of at most 3 is fine
    assert_eq!(
        publish_artifact(&dir, "big", vec![p.clone()], 3, 3, "2026-12-22T00-00-04Z"),
        Ok(PublishOutcome::Published(1))
    );
    // a kept collection still honours a lowered history limit
    for (_, f) in crate::check::history_files(&dir, "big") {
        std::fs::remove_file(f).unwrap();
    }
    std::fs::write(dir.join("big.json"), serde_json::to_string(&many).unwrap()).unwrap();
    for i in 0..2 {
        std::fs::write(dir.join(format!("big.2026-12-22T00-00-0{i}Z.json")), "[]").unwrap();
    }
    assert_eq!(crate::check::history_files(&dir, "big").len(), 2);
    assert!(matches!(
        publish_artifact(&dir, "big", vec![p.clone()], 0, 1, "x"),
        Ok(PublishOutcome::KeptShrunk { .. })
    ));
    assert_eq!(crate::check::history_files(&dir, "big").len(), 1);
    // history is pruned to the limit: 3 changes with limit 1 leave one file
    let mut last = p.clone();
    for i in 0..3 {
        last.name = Some(format!("n{i}"));
        publish_artifact(
            &dir,
            "keep",
            vec![last.clone()],
            0,
            1,
            &format!("2026-12-22T00-00-0{i}Z"),
        )
        .unwrap();
    }
    assert_eq!(crate::check::history_files(&dir, "keep").len(), 1);
    // an unreadable artifact is an error, not a silent overwrite: the old
    // artifact, its history and the shrink guard would be lost
    std::fs::write(dir.join("bad.json"), [0xff, 0xfe, 0x00]).unwrap();
    let err = publish_artifact(&dir, "bad", vec![p.clone()], 0, 3, "x").unwrap_err();
    assert!(err.contains("cannot read"), "{err}");
    assert_eq!(
        std::fs::read(dir.join("bad.json")).unwrap(),
        [0xff, 0xfe, 0x00]
    );
    // readable but not an artifact: same, the guard cannot count it
    std::fs::write(dir.join("bad2.json"), "{not an artifact").unwrap();
    let err = publish_artifact(&dir, "bad2", vec![p.clone()], 0, 3, "x").unwrap_err();
    assert!(err.contains("cannot parse"), "{err}");
    assert_eq!(
        std::fs::read_to_string(dir.join("bad2.json")).unwrap(),
        "{not an artifact"
    );
    // an artifact path that is a directory is reported with the name too
    std::fs::create_dir_all(dir.join("asdir.json")).unwrap();
    let err = publish_artifact(&dir, "asdir", vec![p], 0, 0, "x").unwrap_err();
    assert!(err.contains("asdir"), "{err}");
}

#[test]
fn artifact_order_is_stable() {
    use crate::check::{PublishOutcome, publish_artifact};
    let dir = temp_dir("subd_test_publish_order");
    let mut a = parse::parse_link(VLESS).unwrap();
    a.name = Some("b-name".into());
    let mut b = parse::parse_link("vless://u2@h2.com:443?security=tls#x").unwrap();
    b.name = Some("a-name".into());
    assert_eq!(
        publish_artifact(
            &dir,
            "main",
            vec![a.clone(), b.clone()],
            0,
            3,
            "2026-12-22T00:00:00Z"
        ),
        Ok(PublishOutcome::Published(2))
    );
    // the same set in the other order is the same artifact: no rewrite, no
    // history entry, no new ETag
    assert_eq!(
        publish_artifact(&dir, "main", vec![b, a], 0, 3, "2026-12-22T00:00:01Z"),
        Ok(PublishOutcome::Unchanged)
    );
    assert!(crate::check::history_files(&dir, "main").is_empty());
    // the same base name: the identity tie-break keeps the "#2" suffix stable
    let mut c = parse::parse_link(VLESS).unwrap();
    c.name = Some("same".into());
    c.server = "c1.com".into();
    let mut d = parse::parse_link(VLESS).unwrap();
    d.name = Some("same".into());
    d.server = "c2.com".into();
    assert_eq!(
        publish_artifact(
            &dir,
            "dups",
            vec![c.clone(), d.clone()],
            0,
            3,
            "2026-12-22T00:00:02Z"
        ),
        Ok(PublishOutcome::Published(2))
    );
    assert_eq!(
        publish_artifact(&dir, "dups", vec![d, c], 0, 3, "2026-12-22T00:00:03Z"),
        Ok(PublishOutcome::Unchanged)
    );
    let raw = std::fs::read_to_string(dir.join("dups.json")).unwrap();
    let list: Vec<crate::model::Proxy> = serde_json::from_str(&raw).unwrap();
    let named = |server: &str| {
        list.iter()
            .find(|p| p.server == server)
            .unwrap()
            .name
            .clone()
            .unwrap()
    };
    // c1 sorts first by identity, so it keeps the plain name
    assert_eq!(named("c1.com"), "same");
    assert_eq!(named("c2.com"), "same #2");
}

#[test]
fn parallel_map_slots_keeps_positions() {
    let items: Vec<usize> = (0..8).collect();
    let out = crate::check::parallel_map_slots(&items, 4, |i, _| (i % 2 == 0).then_some(i * 10));
    assert_eq!(out.len(), items.len());
    for (i, slot) in out.iter().enumerate() {
        if i % 2 == 0 {
            assert_eq!(*slot, Some(i * 10), "slot {i}");
        } else {
            assert_eq!(*slot, None, "slot {i}");
        }
    }
    // the compacting variant keeps the old behaviour for closures without None
    assert_eq!(crate::check::parallel_map(&items, 4, |_, x| *x), items);
}

#[test]
fn plan_limit_keeps_highest_priority() {
    let mk = |prio: u8, last: u64, id: &str| {
        let p = parse::parse_link(&format!("vless://{id}@h.com:443?security=tls#n")).unwrap();
        (prio, last, id.to_string(), p)
    };
    let mut plan = vec![
        mk(2, 50, "recent"),
        mk(0, 0, "new"),
        mk(1, 10, "alive"),
        mk(3, 99, "dead"),
    ];
    crate::check::sort_plan(&mut plan);
    let ids: Vec<&str> = plan.iter().map(|(_, _, id, _)| id.as_str()).collect();
    assert_eq!(ids, ["new", "alive", "recent", "dead"]);
    // the probe cap keeps the highest-priority prefix (after the TCP filter)
    let mut reachable = vec!["new", "alive", "recent", "dead"];
    crate::check::limit_probes(&mut reachable, 2);
    assert_eq!(reachable, ["new", "alive"]);
    // 0 = unlimited
    let mut all = vec![1, 2];
    crate::check::limit_probes(&mut all, 0);
    assert_eq!(all, [1, 2]);
    let mut one = vec![1, 2, 3];
    crate::check::limit_probes(&mut one, 1);
    assert_eq!(one, [1]);
}

#[test]
fn publish_verdict_keeps_previous_on_collapse() {
    use crate::check::{PublishVerdict, publish_verdict};
    assert_eq!(publish_verdict(100, 0, 0), PublishVerdict::KeepEmpty);
    assert_eq!(publish_verdict(0, 0, 0), PublishVerdict::KeepEmpty);
    assert_eq!(publish_verdict(100, 5, 0), PublishVerdict::KeepShrunk);
    // below the 20-node floor a small pool is allowed to change
    assert_eq!(publish_verdict(10, 1, 0), PublishVerdict::Publish);
    // a probe cap lowers what counts as a collapse...
    assert_eq!(publish_verdict(100, 20, 20), PublishVerdict::Publish);
    assert_eq!(publish_verdict(100, 5, 20), PublishVerdict::KeepShrunk);
    assert_eq!(publish_verdict(100, 7, 20), PublishVerdict::Publish);
    // ...but a small cap must not disable the guard
    assert_eq!(publish_verdict(100, 1, 10), PublishVerdict::KeepShrunk);
    // cap above the previous artifact changes nothing
    assert_eq!(publish_verdict(10, 1, 100), PublishVerdict::Publish);
    // exact boundary: 30% of prev is still published
    assert_eq!(publish_verdict(100, 30, 0), PublishVerdict::Publish);
    assert_eq!(publish_verdict(0, 3, 0), PublishVerdict::Publish);
}

#[test]
fn build_stops_when_asked() {
    let dir = temp_dir("subd_test_build_stop");
    let cfg: crate::config::Config = serde_json::from_str(&format!(
        r#"{{"sources":[{{"name":"a","url":"http://127.0.0.1:1/x"}}],"data_dir":"{}"}}"#,
        dir.to_string_lossy().replace('\\', "/")
    ))
    .unwrap();
    let stop = std::sync::atomic::AtomicBool::new(true);
    let started = std::time::Instant::now();
    crate::engine::build_stoppable(&cfg, &stop).unwrap();
    assert!(started.elapsed() < std::time::Duration::from_secs(5));
    // a stop must not touch the previous pool or its sidecar
    assert!(!dir.join("pool.json").exists());
    assert!(!dir.join("sources.json").exists());
}

#[test]
fn check_stops_when_asked() {
    let dir = temp_dir("subd_test_check_stop");
    let cfg: crate::config::Config = serde_json::from_str(&format!(
        r#"{{"sources":[],"data_dir":"{}"}}"#,
        dir.to_string_lossy().replace('\\', "/")
    ))
    .unwrap();
    let stop = std::sync::atomic::AtomicBool::new(true);
    let started = std::time::Instant::now();
    // the outcome, not just Ok: the caller exits 130 and keeps the served
    // collection list on Stopped, so a stopped sweep must not claim Published
    assert_eq!(
        crate::check::check_stoppable(&cfg, &stop).unwrap(),
        crate::check::Sweep::Stopped
    );
    assert!(started.elapsed() < std::time::Duration::from_secs(5));
    assert!(!dir.join("all-open-whitelist.json").exists());
    assert!(!dir.join("registry.json").exists());
}

#[test]
fn fetch_errors_do_not_echo_the_source_url() {
    // a port that was just free: connect fails, the URL must not leak into the error
    let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let port = l.local_addr().unwrap().port();
    drop(l);
    let err = crate::engine::fetch(&format!("http://127.0.0.1:{port}/sub?token=SECRET-TOKEN"))
        .unwrap_err();
    assert!(!err.contains("SECRET-TOKEN"), "{err}");
}

#[test]
fn every_protocol_round_trips_through_its_link() {
    let vmess_body = r#"{"v":"2","ps":"n","add":"h.com","port":"443","id":"u","aid":"0","net":"ws","path":"/w","tls":"tls","sni":"h.com"}"#;
    let vmess = format!("vmess://{}", parse::b64_encode(vmess_body));
    let samples = [
        "vless://11111111-2222-3333-4444-555555555555@example.com:443?type=ws&security=tls&sni=example.com&path=%2Fws&host=cdn.example.com#vless%20ws",
        "vless://11111111-2222-3333-4444-555555555555@example.com:443?security=reality&pbk=PUB&sid=ab12&sni=x.com&fp=chrome#reality",
        vmess.as_str(),
        "trojan://pw@example.com:8443?sni=example.com#trojan",
        "ss://YWVzLTEyOC1nY206cHc=@example.com:8388#ss",
        "hysteria2://pw@example.com:443?sni=example.com#hy2",
        "tuic://11111111-2222-3333-4444-555555555555:pw@example.com:443?sni=example.com#tuic",
        "anytls://pw@example.com:443?sni=example.com#anytls",
    ];
    for s in samples {
        let p = parse::parse_link(s).unwrap_or_else(|| panic!("not parsed: {s}"));
        // Xray has no outbound for tuic/anytls: they are skipped, not failed
        let probeable = !matches!(p.kind.as_str(), "tuic" | "anytls");
        assert_eq!(
            crate::xray::outbound(&p).is_some(),
            probeable,
            "xray outbound: {s}"
        );
        let link = format::link(&p).unwrap_or_else(|| panic!("not formatted: {s}"));
        let q = parse::parse_link(&link).unwrap_or_else(|| panic!("not reparsed: {link}"));
        assert_eq!(q.ident(), p.ident(), "round trip changed identity: {s}");
        assert_eq!(q.kind, p.kind);
        assert_eq!(q.tls, p.tls, "tls lost: {s}");
    }
}

#[test]
fn parses_json_proxy_list_source() {
    // bare array of proxy objects (Sub-Store schema): bad entries are skipped
    let art = r#"[
      {"type":"vless","server":"h.com","port":443,"uuid":"u","tls":true,"name":"a"},
      {"type":"trojan","server":"h2.com","port":8443,"password":"p","tls":true},
      {"type":"bogus"}
    ]"#;
    let list = parse::parse_source(art);
    assert_eq!(list.len(), 2, "{list:?}");
    assert_eq!(list[0].kind, "vless");
    assert_eq!(list[1].kind, "trojan");
    // a UTF-8 BOM must not defeat detection
    let with_bom = format!("\u{feff}{art}");
    assert_eq!(parse::parse_source(&with_bom).len(), 2);
    // ... also when it is inside the base64 body (a Windows-edited file that
    // was then encoded)
    let encoded_bom = parse::b64_encode(&with_bom);
    assert_eq!(parse::parse_source(&encoded_bom).len(), 2);
    // JSON that happens to contain "://" is still JSON
    let with_scheme = r#"[{"type":"vless","server":"h.com","port":443,"uuid":"u","tls":true,"name":"see https://x"}]"#;
    assert_eq!(parse::parse_source(with_scheme).len(), 1);
    // non-object elements are ignored, not a panic
    assert!(parse::parse_source("[1,2,\"x\",null]").is_empty());
    // a Clash-style object with a proxies array works too
    let clash = r#"{"proxies":[{"type":"ss","server":"h3.com","port":8388,"cipher":"aes-128-gcm","password":"pw"}]}"#;
    assert_eq!(parse::parse_source(clash).len(), 1);
    // our own artifact can be fed back as a source
    let p = parse::parse_link(VLESS).unwrap();
    let json = serde_json::to_string(&[p]).unwrap();
    assert_eq!(parse::parse_source(&json).len(), 1);
}

#[test]
fn parses_clash_yaml_source() {
    let yaml = r#"
mixed-port: 7890
proxy-groups:
  - { name: PROXY, type: select, proxies: [a, b] }
proxies:
  - name: "a: b # not a comment"
    type: vless
    server: h.com
    port: 443
    uuid: 11111111-2222-3333-4444-555555555555
    tls: true
    network: ws
    ws-opts:
      path: /w
      headers:
        Host: cdn.example.com
  - name: b
    type: trojan
    server: h2.com
    port: "8443"
    password: pw
    sni: h2.com
    skip-cert-verify: false
  - name: broken
    type: vless
  - name: ss
    type: ss
    server: h3.com
    port: 8388
    cipher: aes-128-gcm
    password: pw
rules:
  - MATCH,PROXY
"#;
    let list = parse::parse_source(yaml);
    // the broken entry (no server/port) is skipped, the rest is kept
    assert_eq!(list.len(), 3, "{list:?}");
    assert_eq!(list[0].name.as_deref(), Some("a: b # not a comment"));
    assert_eq!(list[0].server, "h.com");
    assert_eq!(list[0].ws.as_ref().unwrap().path, "/w");
    assert_eq!(list[1].kind, "trojan");
    assert_eq!(list[1].sni.as_deref(), Some("h2.com"));
    // a quoted port is tolerated
    assert_eq!(list[1].port, 8443);
    assert_eq!(list[2].kind, "ss");
    // a base64-wrapped Clash profile is recognized too
    let encoded = parse::b64_encode(yaml);
    assert_eq!(parse::parse_source(&encoded).len(), 3);
    // a trailing second document must not discard the first one
    let multi = format!("{yaml}\n---\nsecond: doc\n");
    assert_eq!(parse::parse_source(&multi).len(), 3);
    // flow form (JSON-like, trailing comma) is still a Clash profile
    let flow = r#"{ "proxies": [ { "name": "f", "type": "vless", "server": "h.com", "port": 443, "uuid": "u", "tls": "true" }, ], }"#;
    let flow_list = parse::parse_source(flow);
    assert_eq!(flow_list.len(), 1, "{flow_list:?}");
    assert!(flow_list[0].tls);
    // aliases are refused: they amplify memory in the YAML parser
    let anchored = "defaults: &d\n  tls: true\nproxies:\n  - name: a\n    type: vless\n    server: h.com\n    port: 443\n    uuid: u\n    <<: *d\n";
    assert!(parse::parse_source(anchored).is_empty());
    // ... and the scan is not fooled by other line breaks, a BOM or '#' in quotes
    for sep in ["\r", "\u{85}", "\u{2028}", "\u{feff}"] {
        let doc = format!(
            "d: &d {{type: vless, server: h.com, port: 443, uuid: u}}\nproxies: [{sep}*d]\n"
        );
        assert!(
            parse::parse_source(&doc).is_empty(),
            "sep {sep:?} bypassed the alias guard"
        );
    }
    let quoted =
        "d: &d {type: vless, server: h.com, port: 443, uuid: u}\nproxies: [\"x # y\", *d]\n";
    assert!(parse::parse_source(quoted).is_empty());
    // a '*' that is not an alias (no anchor) is fine: rules use ,*domain
    let rules = "proxies:\n  - {name: a, type: vless, server: h.com, port: 443, uuid: u}\nrules:\n  - DOMAIN-SUFFIX,*example.com\n";
    assert_eq!(parse::parse_source(rules).len(), 1);
    // a bad first document does not hide a valid second one
    let later = "hello\n---\nproxies: [{type: vless, server: h.com, port: 443, uuid: u}]\n";
    assert_eq!(parse::parse_source(later).len(), 1);
    // a syntax error after a valid document terminates and keeps the profile
    let trailing_bad = format!("{yaml}\n---\n: [unclosed");
    assert_eq!(parse::parse_source(&trailing_bad).len(), 3);
    // malformed YAML is ignored, not a panic
    assert!(parse::parse_source("proxies:\n  - [unclosed\n  : :").is_empty());
    // a link list that merely contains the word proxies is not YAML-parsed
    let links = "vless://u@h.com:443?security=tls#proxies: x\ntrojan://p@h2.com:8443#y";
    assert_eq!(parse::parse_source(links).len(), 2);
}

#[test]
fn http_target_aliases_are_normalized() {
    let dir = temp_dir("subd_test_http_alias");
    std::fs::write(
        dir.join("main.json"),
        r#"[{"type":"vless","server":"h.com","port":443,"name":"n"}]"#,
    )
    .unwrap();
    let cfg = test_cfg(&dir, None, &["main"]);
    let clash = http_once(
        cfg.clone(),
        "GET /share/main?target=mihomo HTTP/1.1\r\nHost: x\r\n\r\n",
    );
    assert!(clash.contains("proxies:"), "{clash}");
    let sb = http_once(
        cfg.clone(),
        "GET /share/main?target=sing-box HTTP/1.1\r\nHost: x\r\n\r\n",
    );
    assert!(sb.contains("\"outbounds\""), "{sb}");
    // the token does not have to be the first query parameter
    let tcfg = test_cfg(&dir, Some("tok"), &["main"]);
    let ok = http_once(
        tcfg,
        "GET /share/main?foo=1&token=tok HTTP/1.1\r\nHost: x\r\n\r\n",
    );
    assert!(ok.starts_with("HTTP/1.1 200"), "{ok}");
}

#[test]
fn parses_ss_in_both_encodings() {
    let a = parse::parse_link("ss://YWVzLTEyOC1nY206cHc=@h.com:8388#a").unwrap();
    let whole = parse::b64_encode("aes-128-gcm:pw@h2.com:8389");
    let b = parse::parse_link(&format!("ss://{whole}#b")).unwrap();
    assert_eq!(a.cipher.as_deref(), Some("aes-128-gcm"));
    assert_eq!(a.password.as_deref(), Some("pw"));
    assert_eq!(b.server, "h2.com");
    assert_eq!(b.port, 8389);
}

#[test]
fn b64_decode_accepts_url_safe_and_unpadded() {
    let raw = parse::b64_encode("vless://u@h.com:443?x=1&y=2");
    let url_safe = raw
        .replace('+', "-")
        .replace('/', "_")
        .trim_end_matches('=')
        .to_string();
    assert_eq!(parse::b64_decode(&url_safe), parse::b64_decode(&raw));
}

#[test]
fn percent_decode_never_panics_on_bad_escapes() {
    for s in [
        "vless://u%zz@h.com:443#x",
        "vless://u%2@h.com:443#x",
        "vless://u%@h.com:443#x",
        "vless://u%FF@h.com:443#x",
    ] {
        let _ = parse::parse_link(s);
    }
}

#[test]
fn parses_singbox_json_source() {
    let cfg = r#"{
      "log": {"level": "warn"},
      "outbounds": [
        {"type": "selector", "tag": "proxy", "outbounds": ["a", "b"]},
        {"type": "vless", "tag": "a", "server": "h.com", "server_port": 443,
         "uuid": "11111111-2222-3333-4444-555555555555",
         "flow": "xtls-rprx-vision",
         "tls": {"enabled": true, "server_name": "x.com", "insecure": false,
                 "alpn": ["h2"], "utls": {"enabled": true, "fingerprint": "chrome"},
                 "reality": {"enabled": true, "public_key": "PUB", "short_id": "ab"}}},
        {"type": "shadowsocks", "tag": "b", "server": "h2.com", "server_port": "8388",
         "method": "aes-128-gcm", "password": "pw"},
        {"type": "hysteria2", "tag": "c", "server": "h3.com", "server_port": 443,
         "password": "pw", "tls": {"enabled": true, "server_name": "h3.com"}},
        {"type": "direct", "tag": "direct"},
        {"type": "vless", "tag": "http-node", "server": "h4.com", "server_port": 443,
         "uuid": "u", "transport": {"type": "http", "path": "/", "host": "cdn.h4.com"}}
      ]
    }"#;
    let list = parse::parse_source(cfg);
    // selector/direct are not proxies; the http transport is imported
    assert_eq!(list.len(), 4, "{list:?}");
    assert_eq!(list[0].kind, "vless");
    assert_eq!(list[0].flow.as_deref(), Some("xtls-rprx-vision"));
    assert!(list[0].tls);
    assert_eq!(list[0].sni.as_deref(), Some("x.com"));
    assert_eq!(list[0].alpn, ["h2"]);
    assert_eq!(list[0].fingerprint.as_deref(), Some("chrome"));
    assert_eq!(list[0].reality.as_ref().unwrap().public_key, "PUB");
    assert_eq!(list[1].kind, "ss");
    assert_eq!(list[1].port, 8388);
    assert_eq!(list[2].kind, "hysteria2");
    assert_eq!(list[3].kind, "vless");
    assert_eq!(list[3].network.as_deref(), Some("http"));
    assert_eq!(list[3].http.as_ref().unwrap().path, "/");
    // a string host (sing-box also accepts it) is read too
    assert_eq!(list[3].http.as_ref().unwrap().host, "cdn.h4.com");
    // a base64-wrapped sing-box config is recognized too
    assert_eq!(parse::parse_source(&parse::b64_encode(cfg)).len(), 4);
}

#[test]
fn singbox_transports_and_edges() {
    let cfg = r#"{"outbounds": [
      {"type": "vmess", "tag": "vm", "server": "h.com", "server_port": 443, "uuid": "u",
       "security": "zero", "alter_id": 2,
       "transport": {"type": "ws", "path": "/w", "headers": {"Host": "cdn.example.com"}}},
      {"type": "vless", "tag": "hu", "server": "h2.com", "server_port": 443, "uuid": "u",
       "transport": {"type": "httpupgrade", "host": "vhost.example.com", "path": "/hu"}},
      {"type": "vless", "tag": "gr", "server": "h3.com", "server_port": 443, "uuid": "u",
       "transport": {"type": "grpc", "service_name": "svc"}},
      {"type": "trojan", "tag": "bad-port", "server": "h4.com", "server_port": 70000, "password": "p"},
      {"type": "tuic", "tag": "no-tls", "server": "h6.com", "server_port": 443, "uuid": "u", "password": "p"},
      {"type": "vless", "tag": "no-uuid", "server": "h7.com", "server_port": 443},
      {"type": "vless", "tag": "empty-server", "server": "", "server_port": 443, "uuid": "u"},
      {"type": "vless", "tag": "insecure", "server": "h8.com", "server_port": 443, "uuid": "u",
       "tls": {"enabled": true, "insecure": true}}
    ]}"#;
    let list = parse::parse_source(cfg);
    let tags: Vec<&str> = list
        .iter()
        .map(|p| p.name.as_deref().unwrap_or(""))
        .collect();
    // out-of-range port, tuic without TLS, missing uuid, empty server: skipped
    assert_eq!(tags, ["vm", "hu", "gr", "insecure"], "{list:?}");
    assert_eq!(list[0].cipher.as_deref(), Some("zero"));
    assert_eq!(list[0].alter_id, Some(2));
    assert_eq!(list[0].ws.as_ref().unwrap().path, "/w");
    assert_eq!(
        list[0].ws.as_ref().unwrap().headers["Host"],
        "cdn.example.com"
    );
    assert_eq!(
        list[1].ws.as_ref().unwrap().headers["Host"],
        "vhost.example.com"
    );
    assert_eq!(list[2].grpc.as_ref().unwrap().service_name, "svc");
    assert!(list[3].skip_cert_verify);
    assert!(!list[3].is_secure());
    // an empty `proxies` list must not hide valid `outbounds`
    let mixed = r#"{"proxies": [], "outbounds": [{"type":"vless","tag":"x","server":"h.com","server_port":443,"uuid":"u","tls":{"enabled":true}}]}"#;
    assert_eq!(parse::parse_source(mixed).len(), 1);
}

#[test]
fn clash_import_keeps_what_mihomo_accepts() {
    // trojan has no `tls` key in mihomo (TLS is implicit there), and mihomo
    // reads weakly typed YAML: strict typing dropped valid nodes
    let yaml = r#"
proxies:
  - {name: t, type: trojan, server: t.com, port: 443, password: pw, sni: t.com}
  - {name: v, type: vless, server: v.com, port: 443, uuid: u, tls: true, servername: cdn.example.com}
  - {name: w, type: vmess, server: w.com, port: 443, uuid: 123456, alterId: "0", alpn: "h2,http/1.1", tls: null, cipher: 12, reality-opts: {public-key: 1234, short-id: 5}}
"#;
    let list = parse::parse_source(yaml);
    assert_eq!(list.len(), 3, "{list:?}");
    // without the implicit TLS the plaintext policy dropped the trojan node
    assert!(list[0].is_secure(), "{:?}", list[0]);
    // mihomo names the SNI `servername` for vless/vmess
    assert_eq!(list[1].sni.as_deref(), Some("cdn.example.com"));
    // weakly typed values do not drop the node
    assert_eq!(list[2].uuid.as_deref(), Some("123456"));
    assert_eq!(list[2].alter_id, Some(0));
    assert_eq!(list[2].alpn, ["h2", "http/1.1"]);
    assert!(!list[2].tls);
    assert_eq!(list[2].cipher.as_deref(), Some("12"));
    let r = list[2].reality.as_ref().unwrap();
    assert_eq!((r.public_key.as_str(), r.short_id.as_str()), ("1234", "5"));
}

#[test]
fn links_keep_what_the_recent_changes_touched() {
    // vmess + xhttp: the transport options must survive the link
    let x: crate::model::Proxy = serde_json::from_str(
        r#"{"type":"vmess","server":"h.com","port":443,"uuid":"u","tls":true,"network":"xhttp","xhttp-opts":{"path":"/x","host":"cdn","mode":"packet-up","extra":{"k":"v"}},"name":"n"}"#,
    )
    .unwrap();
    let back = parse::parse_link(&format::link(&x).unwrap()).unwrap();
    let xo = back.xhttp.as_ref().expect("xhttp lost");
    assert_eq!((xo.path.as_str(), xo.mode.as_str()), ("/x", "packet-up"));
    assert_eq!(xo.host.as_deref(), Some("cdn"));
    assert!(xo.extra.is_some());
    // tuic: `insecure` is written and read
    let t: crate::model::Proxy = serde_json::from_str(
        r#"{"type":"tuic","server":"h.com","port":443,"uuid":"u","password":"p","tls":true,"skip-cert-verify":true,"name":"n"}"#,
    )
    .unwrap();
    assert!(
        parse::parse_link(&format::link(&t).unwrap())
            .unwrap()
            .skip_cert_verify
    );
    // trojan plaintext: a missing security would come back as TLS
    let tr: crate::model::Proxy = serde_json::from_str(
        r#"{"type":"trojan","server":"h.com","port":443,"password":"p","tls":false,"name":"n"}"#,
    )
    .unwrap();
    assert!(!parse::parse_link(&format::link(&tr).unwrap()).unwrap().tls);
    // reality without a fingerprint: Clash gets the chrome default too
    let r = parse::parse_link("vless://u@h.com:443?security=reality&pbk=PUB&sid=ab#r").unwrap();
    let clash = format::to_clash(&[r]);
    assert!(clash.contains("client-fingerprint: \"chrome\""), "{clash}");
}

#[test]
fn an_empty_fingerprint_does_not_beat_the_default() {
    let p = parse::parse_link("vless://u@h.com:443?security=reality&pbk=PUB&sid=ab&fp=#r").unwrap();
    assert_eq!(p.fingerprint, None);
    // sing-box rejects the whole profile for reality without a fingerprint
    let v: serde_json::Value = serde_json::from_str(&format::to_singbox(&[p])).unwrap();
    assert_eq!(v["outbounds"][1]["tls"]["utls"]["fingerprint"], "chrome");
}

#[test]
fn links_keep_grpc_service_name_and_alpn() {
    let g: crate::model::Proxy = serde_json::from_str(
        r#"{"type":"vmess","server":"h.com","port":443,"uuid":"u","network":"grpc","tls":true,"grpc-opts":{"grpc-service-name":"svc"},"name":"n"}"#,
    )
    .unwrap();
    let back = parse::parse_link(&format::link(&g).unwrap()).unwrap();
    assert_eq!(
        back.grpc.as_ref().map(|x| x.service_name.as_str()),
        Some("svc")
    );
    let t: crate::model::Proxy = serde_json::from_str(
        r#"{"type":"tuic","server":"h.com","port":443,"uuid":"u","password":"p","tls":true,"alpn":["h3"],"name":"n"}"#,
    )
    .unwrap();
    let back = parse::parse_link(&format::link(&t).unwrap()).unwrap();
    assert_eq!(back.alpn, ["h3"]);
}

#[test]
fn singbox_reality_gets_utls_and_vmess_keeps_security() {
    let r: crate::model::Proxy = serde_json::from_str(
        r#"{"type":"vless","server":"h.com","port":443,"uuid":"u","tls":true,"reality-opts":{"public-key":"PUB","short-id":"ab"}}"#,
    )
    .unwrap();
    let v: serde_json::Value = serde_json::from_str(&format::to_singbox(&[r])).unwrap();
    // outbounds[0] is the selector: sing-box refuses reality without uTLS and
    // would reject the whole profile
    assert_eq!(v["outbounds"][1]["tls"]["utls"]["fingerprint"], "chrome");
    let m: crate::model::Proxy = serde_json::from_str(
        r#"{"type":"vmess","server":"h.com","port":443,"uuid":"u","cipher":"zero","tls":true}"#,
    )
    .unwrap();
    let v: serde_json::Value = serde_json::from_str(&format::to_singbox(&[m])).unwrap();
    assert_eq!(v["outbounds"][1]["security"], "zero");
}

#[test]
fn clash_skips_xhttp_where_mihomo_cannot_use_it() {
    let vm: crate::model::Proxy = serde_json::from_str(
        r#"{"type":"vmess","server":"h.com","port":443,"uuid":"u","network":"xhttp","tls":true,"xhttp-opts":{"path":"/x","mode":"auto"}}"#,
    )
    .unwrap();
    // mihomo would silently fall back to TCP for vmess xhttp
    assert!(!format::to_clash(&[vm]).contains("h.com"));
    let vl: crate::model::Proxy = serde_json::from_str(
        r#"{"type":"vless","server":"h.com","port":443,"uuid":"u","network":"xhttp","tls":true,"xhttp-opts":{"path":"/x","mode":"auto"}}"#,
    )
    .unwrap();
    assert!(format::to_clash(&[vl]).contains("xhttp-opts"));
}

#[test]
fn build_accepts_singbox_source_and_applies_policy() {
    use std::io::{Read, Write};
    let dir = temp_dir("subd_test_build_singbox");
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    let body = r#"{"outbounds":[
        {"type":"vless","tag":"ok","server":"h.com","server_port":443,"uuid":"u","tls":{"enabled":true}},
        {"type":"tuic","tag":"no-tls","server":"h2.com","server_port":443,"uuid":"u","password":"p"},
        {"type":"vless","tag":"insecure","server":"h3.com","server_port":443,"uuid":"u","tls":{"enabled":true,"insecure":true}},
        {"type":"direct","tag":"direct"}]}"#;
    let served = body.to_string();
    let t = std::thread::spawn(move || {
        let (mut s, _) = listener.accept().unwrap();
        let mut buf = [0u8; 2048];
        let _ = s.read(&mut buf);
        let resp = format!(
            "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
            served.len(),
            served
        );
        let _ = s.write_all(resp.as_bytes());
    });
    let cfg: crate::config::Config = serde_json::from_str(&format!(
        r#"{{"sources":[{{"name":"local","url":"http://127.0.0.1:{}/sub"}}],"data_dir":"{}"}}"#,
        addr.port(),
        dir.to_string_lossy().replace('\\', "/")
    ))
    .unwrap();
    crate::engine::build(&cfg).unwrap();
    t.join().unwrap();
    let pool: Vec<crate::model::Proxy> =
        serde_json::from_str(&std::fs::read_to_string(dir.join("pool.json")).unwrap()).unwrap();
    // tuic without TLS and direct are skipped by the converter; the insecure
    // vless is dropped by the pool policy
    assert_eq!(pool.len(), 1, "{pool:?}");
    assert_eq!(pool[0].source.as_deref(), Some("local"));
    assert!(pool[0].tls);
    let side: serde_json::Value =
        serde_json::from_str(&std::fs::read_to_string(dir.join("sources.json")).unwrap()).unwrap();
    assert_eq!(side["sources"][0]["parsed"], 2);
    assert_eq!(side["sources"][0]["unique"], 1);
}

#[test]
fn clash_yaml_round_trips_through_yaml_parser() {
    let mut p = parse::parse_link(VLESS).unwrap();
    p.network = Some("ws".into());
    p.name = Some("n\u{FFFF}\n\"x\"".into());
    p.ws = Some(crate::model::WsOpts {
        path: "/a b\u{FFFE}".into(),
        headers: serde_json::Map::from_iter([
            ("a: b".to_string(), serde_json::json!("c")),
            ("Host".to_string(), serde_json::json!("x")),
            ("nested".to_string(), serde_json::json!([["a"], ["b"]])),
        ]),
    });
    let yaml = format::to_clash(&[p.clone()]);
    let v: serde_json::Value = yaml_serde::from_str(&yaml).expect("emitted YAML must parse");
    let proxy = &v["proxies"][0];
    assert_eq!(proxy["name"], p.name.clone().unwrap());
    assert_eq!(proxy["ws-opts"]["headers"]["a: b"], "c");
    assert_eq!(
        proxy["ws-opts"]["headers"]["nested"],
        serde_json::json!([["a"], ["b"]])
    );
    assert_eq!(proxy["ws-opts"]["path"], "/a b\u{FFFE}");
}

#[test]
fn clash_trojan_ws_keeps_network() {
    let p = parse::parse_link("trojan://pw@h.com:443?sni=h.com&type=ws&path=%2Fx&host=cdn.x.com#t")
        .unwrap();
    let yaml = format::to_clash(&[p]);
    assert!(yaml.contains("network: \"ws\""), "{yaml}");
    assert!(yaml.contains("ws-opts"), "{yaml}");
}

#[test]
fn singbox_skips_unknown_transports() {
    // vmess over mKCP: sing-box cannot express it here -> skip, never plain TCP
    let body = r#"{"v":"2","ps":"n","add":"h.com","port":"443","id":"u","aid":"0","net":"kcp"}"#;
    let link = format!("vmess://{}", parse::b64_encode(body));
    let p = parse::parse_link(&link).unwrap();
    assert_eq!(p.network.as_deref(), Some("kcp"));
    let v: serde_json::Value = serde_json::from_str(&format::to_singbox(&[p])).unwrap();
    assert_eq!(v["outbounds"].as_array().unwrap().len(), 2);
}

#[test]
fn http_token_is_percent_decoded() {
    let dir = temp_dir("subd_test_http_token_enc");
    std::fs::write(dir.join("main.json"), "[]").unwrap();
    let cfg = test_cfg(&dir, Some("a+b&c"), &["main"]);
    let ok = http_once(
        cfg.clone(),
        "GET /share/main?token=a%2Bb%26c HTTP/1.1\r\nHost: x\r\n\r\n",
    );
    assert!(ok.starts_with("HTTP/1.1 200"), "{ok}");
    // the index echoes the token encoded, so its links work
    let page = http_once(cfg, "GET /?token=a%2Bb%26c HTTP/1.1\r\nHost: x\r\n\r\n");
    assert!(page.contains("/share/col/main?token=a%2Bb%26c"), "{page}");
    // a raw '+' stays '+', it is not turned into a space
    let plus = http_once(
        test_cfg(&dir, Some("a+b"), &["main"]),
        "GET /share/main?token=a+b HTTP/1.1\r\nHost: x\r\n\r\n",
    );
    assert!(plus.starts_with("HTTP/1.1 200"), "{plus}");
}

#[test]
fn http_duplicate_if_none_match_is_combined() {
    let dir = temp_dir("subd_test_http_inm_dup");
    std::fs::write(dir.join("main.json"), "[]").unwrap();
    let cfg = test_cfg(&dir, None, &["main"]);
    let first = http_once(
        cfg.clone(),
        "GET /share/main?target=json HTTP/1.1\r\nHost: x\r\n\r\n",
    );
    let tag = first
        .lines()
        .find_map(|l| l.strip_prefix("ETag: "))
        .unwrap()
        .to_string();
    // RFC 9110: repeated fields are one comma-separated list
    let second = http_once(
        cfg,
        &format!(
            "GET /share/main?target=json HTTP/1.1\r\nHost: x\r\nIf-None-Match: \"stale\"\r\nIf-None-Match: {tag}\r\n\r\n"
        ),
    );
    assert!(second.starts_with("HTTP/1.1 304"), "{second}");
}

#[test]
fn http_head_artifact_not_modified() {
    let dir = temp_dir("subd_test_http_head_304");
    std::fs::write(dir.join("main.json"), "[]").unwrap();
    let cfg = test_cfg(&dir, None, &["main"]);
    let first = http_once(
        cfg.clone(),
        "HEAD /share/main?target=json HTTP/1.1\r\nHost: x\r\n\r\n",
    );
    assert!(first.starts_with("HTTP/1.1 200"), "{first}");
    assert!(first.contains("Vary: User-Agent"), "{first}");
    assert!(
        first.ends_with("\r\n\r\n"),
        "HEAD must have no body: {first:?}"
    );
    let tag = first
        .lines()
        .find_map(|l| l.strip_prefix("ETag: "))
        .unwrap()
        .to_string();
    let second = http_once(
        cfg,
        &format!(
            "HEAD /share/main?target=json HTTP/1.1\r\nHost: x\r\nIf-None-Match: {tag}\r\n\r\n"
        ),
    );
    assert!(second.starts_with("HTTP/1.1 304"), "{second}");
    assert!(second.contains("ETag:"), "{second}");
    assert!(second.ends_with("\r\n\r\n"), "{second:?}");
}

#[test]
fn http_request_with_bare_lf_is_read() {
    let dir = temp_dir("subd_test_http_lf");
    std::fs::write(dir.join("main.json"), "[]").unwrap();
    let cfg = test_cfg(&dir, None, &["main"]);
    let started = std::time::Instant::now();
    let resp = http_once(cfg, "GET /share/main?target=json HTTP/1.1\nHost: x\n\n");
    assert!(resp.starts_with("HTTP/1.1 200"), "{resp}");
    assert!(
        started.elapsed() < std::time::Duration::from_secs(5),
        "waited for the read timeout"
    );
}

#[test]
fn http_edge_requests() {
    let dir = temp_dir("subd_test_http_edge");
    std::fs::write(dir.join("main.json"), "[]").unwrap();
    let cfg = test_cfg(&dir, Some("tok"), &["main"]);
    // absolute-form target (a client configured with us as its proxy): the
    // path is routed, not 404ed (RFC 9112 requires accepting it)
    let resp = http_once(
        cfg.clone(),
        "GET http://127.0.0.1:18081/share/main?target=json&token=tok HTTP/1.1\r\nHost: x\r\n\r\n",
    );
    assert!(resp.starts_with("HTTP/1.1 200"), "{resp}");
    // authority only: the path is "/"
    let resp = http_once(
        cfg.clone(),
        "GET http://127.0.0.1:18081?token=tok HTTP/1.1\r\nHost: x\r\n\r\n",
    );
    assert!(resp.starts_with("HTTP/1.1 200"), "{resp}");
    // a `://` inside the query of an origin-form target is not an authority
    let resp = http_once(
        cfg.clone(),
        "GET /share/main?u=http://x&target=json&token=tok HTTP/1.1\r\nHost: x\r\n\r\n",
    );
    assert!(resp.contains("application/json"), "{resp}");
    // the index can echo a bearer token: it must not be cached by a shared cache
    assert!(resp.contains("Cache-Control: private, no-cache"), "{resp}");
    // a method other than GET/HEAD: 405 with the Allow header
    let resp = http_once(cfg, "OPTIONS /share/main HTTP/1.1\r\nHost: x\r\n\r\n");
    assert!(resp.starts_with("HTTP/1.1 405"), "{resp}");
    assert!(resp.contains("Allow: GET, HEAD"), "{resp}");
}

#[test]
fn a_typo_format_key_does_not_hide_a_real_one() {
    use std::collections::BTreeMap;
    let mut formats = BTreeMap::new();
    // "aaa" sorts first and matches the UA, but the server cannot render it
    formats.insert("aaa".to_string(), vec!["clash".to_string()]);
    formats.insert("clash".to_string(), vec!["mihomo".to_string()]);
    assert_eq!(
        crate::server::pick_format("clash/1.0 mihomo/2.0", "", &formats),
        "clash"
    );
    let mut only = BTreeMap::new();
    only.insert("aaa".to_string(), vec!["clash".to_string()]);
    assert_eq!(crate::server::pick_format("clash", "", &only), "b64");
}

#[test]
fn response_write_has_an_absolute_deadline() {
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    // a client that holds the connection without reading: the kernel buffers
    // fill up and the write blocks (detached: the test must not wait for it)
    let _client = std::thread::spawn(move || {
        let c = std::net::TcpStream::connect(addr).unwrap();
        // longer than the upper bound below: a version without the absolute
        // deadline would block until this close and fail the '< 3 s' assert
        std::thread::sleep(std::time::Duration::from_secs(5));
        drop(c);
    });
    let (mut srv, _) = listener.accept().unwrap();
    let chunk = vec![b'x'; 1 << 20];
    let deadline = std::time::Instant::now() + std::time::Duration::from_millis(300);
    let started = std::time::Instant::now();
    // the kernel buffers eventually fill; a per-write timeout would then keep
    // going while the client trickles, the absolute deadline ends it
    let mut total = 0usize;
    while crate::server::write_bounded(&mut srv, &chunk, deadline) {
        total += chunk.len();
        assert!(total < 1 << 30, "wrote 1 GiB to a client that never reads");
    }
    let took = started.elapsed();
    assert!(
        took < std::time::Duration::from_secs(3),
        "took {took:?} after {total} bytes"
    );
    assert!(
        took >= std::time::Duration::from_millis(250),
        "gave up before the deadline: {took:?}"
    );
    drop(srv);
}

#[test]
fn export_renders_every_client_format() {
    let p = parse::parse_link(VLESS).unwrap();
    let artifact = serde_json::to_string(&[p]).unwrap();
    // json is the artifact as stored: unknown fields survive (like the HTTP branch)
    let with_future = r#"[{"type":"vless","server":"h.com","port":443,"uuid":"u","tls":true,"unknown_future_field":7}]"#;
    let out = crate::engine::export("json", with_future).unwrap();
    assert!(out.contains("unknown_future_field"), "{out}");
    assert!(
        crate::engine::export("json", &artifact)
            .unwrap()
            .contains("\"type\"")
    );
    // clash/singbox carry the node itself, not just the top-level keys
    let clash = crate::engine::export("clash", &artifact).unwrap();
    assert!(clash.contains("proxies:"), "{clash}");
    assert!(clash.contains("example.com"), "{clash}");
    // the VLESS fixture is xhttp, which sing-box cannot express: use a ws node
    let ws = parse::parse_link("vless://u@h.com:443?security=tls&type=ws&path=%2Fw#w").unwrap();
    let ws_artifact = serde_json::to_string(&[ws]).unwrap();
    let sb = crate::engine::export("singbox", &ws_artifact).unwrap();
    assert!(sb.contains("\"outbounds\""), "{sb}");
    assert!(sb.contains("h.com"), "{sb}");
    let b64 = crate::engine::export("b64", &artifact).unwrap();
    assert_eq!(parse::parse_source(&b64).len(), 1);
    assert!(
        crate::engine::export("links", &artifact)
            .unwrap()
            .starts_with("vless://")
    );
    // the format is checked before the input is parsed
    let unknown = crate::engine::export("nope", "").unwrap_err();
    assert!(unknown.contains("unknown format"), "{unknown}");
    assert!(crate::engine::export("json", "{not json").is_err());
}

#[test]
fn h2_transport_options_reach_every_format() {
    let body = r#"{"v":"2","ps":"n","add":"h.com","port":"443","id":"u","aid":"0","net":"h2","path":"/h2path","host":"cdn.example.com","tls":"tls","sni":"h.com"}"#;
    let link = format!("vmess://{}", parse::b64_encode(body));
    let p = parse::parse_link(&link).unwrap();
    assert_eq!(p.http.as_ref().unwrap().path, "/h2path");
    assert_eq!(p.http.as_ref().unwrap().host, "cdn.example.com");
    let clash = format::to_clash(std::slice::from_ref(&p));
    assert!(clash.contains("network: \"h2\""), "{clash}");
    assert!(clash.contains("h2-opts"), "{clash}");
    assert!(clash.contains("/h2path"), "{clash}");
    let sb = format::to_singbox(std::slice::from_ref(&p));
    assert!(sb.contains("\"type\": \"http\""), "{sb}");
    assert!(sb.contains("/h2path"), "{sb}");
    // the link keeps the options, so a round trip does not lose them
    let round = parse::parse_link(&format::link(&p).unwrap()).unwrap();
    assert_eq!(round.http.as_ref().unwrap().path, "/h2path");
    assert_eq!(round.http.as_ref().unwrap().host, "cdn.example.com");
    // vless type=http too
    let v =
        parse::parse_link("vless://u@h2.com:443?security=tls&type=http&path=%2Fx&host=cdn.x.com#v")
            .unwrap();
    assert_eq!(v.http.as_ref().unwrap().path, "/x");
    assert_eq!(v.http.as_ref().unwrap().host, "cdn.x.com");
    // the vmess share link names HTTP/2 "h2", not "http"
    let out_link = format::link(&p).unwrap();
    let raw = parse::b64_decode(out_link.trim_start_matches("vmess://")).unwrap();
    let vj: serde_json::Value = serde_json::from_slice(&raw).unwrap();
    assert_eq!(vj["net"], "h2");
    // vless type=h2 (mihomo's name) reaches Clash and sing-box
    let vh =
        parse::parse_link("vless://u@h2.com:443?security=tls&type=h2&path=%2Fh2&host=cdn.h2#vh")
            .unwrap();
    let clash = format::to_clash(std::slice::from_ref(&vh));
    assert!(clash.contains("network: \"h2\""), "{clash}");
    assert!(clash.contains("/h2"), "{clash}");
    let sb = format::to_singbox(std::slice::from_ref(&vh));
    assert!(sb.contains("\"type\": \"http\""), "{sb}");
    // the URL scheme uses Xray's name, not mihomo's
    let url = format::link(&vh).unwrap();
    assert!(url.contains("type=http"), "{url}");
    assert!(!url.contains("type=h2"), "{url}");
    // a node without options still gets the client default path
    let mut no_opts = vh.clone();
    no_opts.http = None;
    let clash = format::to_clash(std::slice::from_ref(&no_opts));
    assert!(clash.contains("path: \"/\""), "{clash}");
    // the probe cannot use it: Xray removed the HTTP transport in 26.12.22
    // (migrated to XHTTP), so the node is skipped like http1
    assert!(crate::xray::outbound(&vh).is_none());
}

#[test]
fn vless_flow_survives_links_and_singbox() {
    let p = parse::parse_link("vless://u@h.com:443?security=tls&flow=xtls-rprx-vision#v").unwrap();
    assert_eq!(p.flow.as_deref(), Some("xtls-rprx-vision"));
    let link = format::link(&p).unwrap();
    assert!(link.contains("flow=xtls-rprx-vision"), "{link}");
    // the b64 format is just the link list
    assert!(
        parse::b64_decode(&format::to_b64(std::slice::from_ref(&p)))
            .map(|raw| String::from_utf8_lossy(&raw).contains("flow=xtls-rprx-vision"))
            .unwrap_or(false)
    );
    assert_eq!(
        parse::parse_link(&link).unwrap().flow.as_deref(),
        Some("xtls-rprx-vision")
    );
    let sb = format::to_singbox(std::slice::from_ref(&p));
    assert!(sb.contains("\"flow\": \"xtls-rprx-vision\""), "{sb}");
    // the link keeps what the source said, but sing-box gets only the value it
    // supports (the -udp443 variant would fail the whole profile load)
    let udp = parse::parse_link("vless://u@h.com:443?security=tls&flow=xtls-rprx-vision-udp443#v")
        .unwrap();
    assert!(
        format::link(&udp)
            .unwrap()
            .contains("flow=xtls-rprx-vision-udp443")
    );
    assert!(
        !format::to_singbox(std::slice::from_ref(&udp)).contains("\"flow\""),
        "{udp:?}"
    );
    // vision is TCP-only
    let ws = parse::parse_link("vless://u@h.com:443?security=tls&type=ws&flow=xtls-rprx-vision#v")
        .unwrap();
    assert!(
        !format::to_singbox(std::slice::from_ref(&ws)).contains("\"flow\""),
        "{ws:?}"
    );
    // no flow, no query parameter
    let plain = parse::parse_link("vless://u@h.com:443?security=tls#v").unwrap();
    assert!(!format::link(&plain).unwrap().contains("flow="));
}

#[test]
fn malformed_links_do_not_panic() {
    for s in [
        "",
        "://",
        "vless://",
        "vless://@",
        "vless://u@",
        "vless://u@h.com:notaport",
        "vless://u@h.com:99999",
        "vless://u@[::1",
        "vmess://!!!!",
        "vmess://aGVsbG8=",
        "ss://",
        "ss://!!!!@h.com:1",
        "trojan://@:",
        "hysteria2://",
        "tuic://",
        "\u{0}\u{1}\u{2}",
    ] {
        let _ = parse::parse_link(s);
    }
    let _ = parse::parse_source("\u{0}not a list\u{1}");
    let _ = parse::parse_source(&parse::b64_encode("vless://u@h.com:443?security=tls#x"));
}

#[test]
fn history_snapshots_never_overwrite_each_other() {
    let dir = temp_dir("subd_test_history_slots");
    crate::check::save_history(&dir, "c", b"one", "2026-12-22T00:00:00Z").unwrap();
    // the same second with different content goes to the next free second
    crate::check::save_history(&dir, "c", b"two", "2026-12-22T00:00:00Z").unwrap();
    // identical content is a no-op
    crate::check::save_history(&dir, "c", b"two", "2026-12-22T00:00:00Z").unwrap();
    let files = crate::check::history_files(&dir, "c");
    let stamps: Vec<&str> = files.iter().map(|(s, _)| s.as_str()).collect();
    assert_eq!(stamps, ["2026-12-22T00-00-00Z", "2026-12-22T00-00-01Z"]);
    assert_eq!(std::fs::read(&files[0].1).unwrap(), b"one");
    assert_eq!(std::fs::read(&files[1].1).unwrap(), b"two");
    // a leap day is formatted and parsed consistently, and the collision
    // rolls over into the next day
    crate::check::save_history(&dir, "d", b"x", "2028-02-29T23:59:59Z").unwrap();
    assert!(dir.join("d.2028-02-29T23-59-59Z.json").exists());
    crate::check::save_history(&dir, "d", b"y", "2028-02-29T23:59:59Z").unwrap();
    assert!(dir.join("d.2028-03-01T00-00-00Z.json").exists());
    // a stamp that is not one of ours is refused instead of overwriting
    assert!(crate::check::save_history(&dir, "c", b"z", "x").is_err());
    // a name with a separator cannot escape the data dir
    assert!(crate::check::save_history(&dir, "a/b", b"x", "2026-12-22T00:00:00Z").is_err());
}

#[test]
fn rollback_prunes_history_like_a_publish() {
    let dir = temp_dir("subd_test_rollback_prune");
    let cfg: crate::config::Config = serde_json::from_str(&format!(
        r#"{{"sources":[],"collection":"main","data_dir":"{}","artifact_history":1}}"#,
        dir.to_string_lossy().replace('\\', "/")
    ))
    .unwrap();
    std::fs::write(
        dir.join("main.json"),
        r#"[{"type":"vless","server":"new.com","port":443}]"#,
    )
    .unwrap();
    // stamps in the future (a restored backup, a clock step back): the
    // snapshot of the just-replaced artifact is then the OLDEST one
    std::fs::write(
        dir.join("main.2030-12-20T00-00-00Z.json"),
        r#"[{"type":"vless","server":"older.com","port":443}]"#,
    )
    .unwrap();
    std::fs::write(
        dir.join("main.2030-12-21T00-00-00Z.json"),
        r#"[{"type":"vless","server":"old.com","port":443}]"#,
    )
    .unwrap();
    crate::engine::rollback(&cfg, "main", "2030-12-21T00-00-00Z").unwrap();
    let cur = std::fs::read_to_string(dir.join("main.json")).unwrap();
    assert!(cur.contains("old.com"), "{cur}");
    // the replaced artifact is kept (it is never the snapshot pruned), and
    // history stays within the limit otherwise
    let files = crate::check::history_files(&dir, "main");
    assert_eq!(files.len(), 2, "{files:?}");
    let kept: Vec<String> = files
        .iter()
        .map(|(_, f)| std::fs::read_to_string(f).unwrap())
        .collect();
    assert!(kept.iter().any(|k| k.contains("new.com")), "{kept:?}");
}

#[test]
fn a_noop_rollback_still_prunes_history() {
    let dir = temp_dir("subd_test_rollback_noop_prune");
    let cfg: crate::config::Config = serde_json::from_str(&format!(
        r#"{{"sources":[],"collection":"main","data_dir":"{}","artifact_history":1}}"#,
        dir.to_string_lossy().replace('\\', "/")
    ))
    .unwrap();
    let body = r#"[{"type":"vless","server":"same.com","port":443}]"#;
    std::fs::write(dir.join("main.json"), body).unwrap();
    // the target equals the current artifact: nothing is kept ...
    std::fs::write(dir.join("main.2026-12-21T00-00-00Z.json"), body).unwrap();
    std::fs::write(dir.join("main.2026-12-22T00-00-00Z.json"), "[]").unwrap();
    crate::engine::rollback(&cfg, "main", "2026-12-21T00-00-00Z").unwrap();
    // ... but the lowered limit is still applied
    assert_eq!(crate::check::history_files(&dir, "main").len(), 1);
}

#[test]
fn rollback_with_history_disabled_adds_no_snapshot() {
    let dir = temp_dir("subd_test_rollback_nohist");
    let cfg: crate::config::Config = serde_json::from_str(&format!(
        r#"{{"sources":[],"collection":"main","data_dir":"{}","artifact_history":0}}"#,
        dir.to_string_lossy().replace('\\', "/")
    ))
    .unwrap();
    std::fs::write(
        dir.join("main.json"),
        r#"[{"type":"vless","server":"new.com","port":443}]"#,
    )
    .unwrap();
    std::fs::write(
        dir.join("main.2026-12-21T00-00-00Z.json"),
        r#"[{"type":"vless","server":"old.com","port":443}]"#,
    )
    .unwrap();
    crate::engine::rollback(&cfg, "main", "2026-12-21T00-00-00Z").unwrap();
    // existing files are untouched, but no new snapshot is written
    assert_eq!(crate::check::history_files(&dir, "main").len(), 1);
}

#[test]
fn clash_and_json_sources_import_list_transport_options() {
    // mihomo writes http-opts.path and h2-opts.host as lists
    let yaml = r#"proxies:
  - {name: a, type: vmess, server: a.com, port: 443, uuid: u, network: h2, h2-opts: {host: [cdn.a.com], path: /a}}
  - {name: b, type: vmess, server: b.com, port: 443, uuid: u, network: http, http-opts: {path: ["/b"], host: [cdn.b.com]}}
"#;
    let list = parse::parse_source(yaml);
    assert_eq!(list.len(), 2, "{list:?}");
    assert_eq!(list[0].http.as_ref().unwrap().path, "/a");
    assert_eq!(list[0].http.as_ref().unwrap().host, "cdn.a.com");
    assert_eq!(list[1].http.as_ref().unwrap().path, "/b");
    assert_eq!(list[1].http.as_ref().unwrap().host, "cdn.b.com");
    // the same shapes in a JSON proxy list (Sub-Store schema)
    let json = r#"[{"type":"vmess","server":"c.com","port":443,"uuid":"u","network":"http","http-opts":{"path":["/c"],"host":["cdn.c.com"]}}]"#;
    let list = parse::parse_source(json);
    assert_eq!(list.len(), 1);
    assert_eq!(list[0].http.as_ref().unwrap().path, "/c");
    assert_eq!(list[0].http.as_ref().unwrap().host, "cdn.c.com");
    // both keys at once: mihomo picks by network, and the node must not be
    // dropped as a serde duplicate field
    let both = r#"proxies:
  - {name: d, type: vmess, server: d.com, port: 443, uuid: u, network: h2, http-opts: {path: ["/http1"]}, h2-opts: {host: [cdn.d], path: /h2}}
  - {name: e, type: vmess, server: e.com, port: 443, uuid: u, network: http, http-opts: {path: ["/http1"]}, h2-opts: {path: /h2}}
"#;
    let list = parse::parse_source(both);
    assert_eq!(list.len(), 2, "{list:?}");
    assert_eq!(list[0].http.as_ref().unwrap().path, "/h2");
    assert_eq!(list[0].http.as_ref().unwrap().host, "cdn.d");
    assert_eq!(list[1].http.as_ref().unwrap().path, "/http1");
    let json = r#"[{"type":"vmess","server":"f.com","port":443,"uuid":"u","network":"h2","http-opts":{"path":["/http1"]},"h2-opts":{"path":"/h2"}}]"#;
    let list = parse::parse_source(json);
    assert_eq!(list[0].http.as_ref().unwrap().path, "/h2");
}

#[test]
fn mihomo_http1_is_kept_apart_from_h2() {
    let yaml = r#"proxies:
  - {name: h1, type: vmess, server: a.com, port: 443, uuid: u, network: http, http-opts: {method: GET, path: ["/a"], headers: {Host: [cdn.a], X-Test: [v1, v2]}}}
  - {name: h2, type: vmess, server: b.com, port: 443, uuid: u, network: h2, h2-opts: {path: /b, host: [cdn.b]}}
"#;
    let list = parse::parse_source(yaml);
    assert_eq!(list.len(), 2, "{list:?}");
    // mihomo's `http` is HTTP/1.1 masking, not h2
    assert_eq!(list[0].network.as_deref(), Some("http1"));
    assert_eq!(list[0].http.as_ref().unwrap().path, "/a");
    assert_eq!(list[0].http.as_ref().unwrap().host, "cdn.a");
    assert_eq!(list[0].http.as_ref().unwrap().method, "GET");
    assert_eq!(
        list[0].http.as_ref().unwrap().headers.get("X-Test"),
        Some(&serde_json::json!(["v1", "v2"]))
    );
    assert_eq!(list[1].network.as_deref(), Some("h2"));
    // Clash keeps it for a round trip ...
    let h1 = list[0].clone();
    let clash = format::to_clash(std::slice::from_ref(&h1));
    assert!(clash.contains("network: \"http\""), "{clash}");
    assert!(clash.contains("http-opts"), "{clash}");
    assert!(clash.contains("cdn.a"), "{clash}");
    assert!(clash.contains("method: \"GET\""), "{clash}");
    assert!(clash.contains("X-Test"), "{clash}");
    // ... but Xray cannot probe it, and sing-box/links cannot express it
    assert!(crate::xray::outbound(&list[0]).is_none());
    assert!(format::link(&list[0]).is_none());
    let v: serde_json::Value =
        serde_json::from_str(&format::to_singbox(std::slice::from_ref(&list[0]))).unwrap();
    assert_eq!(v["outbounds"].as_array().unwrap().len(), 2);
    // h2 is not probeable either: Xray removed the HTTP transport
    assert!(crate::xray::outbound(&list[1]).is_none());
    // a bare JSON array keeps `http` as h2: it may be our own artifact
    let json = r#"[{"type":"vmess","server":"c.com","port":443,"uuid":"u","network":"http","http-opts":{"path":"/c","host":"cdn.c"}}]"#;
    let list = parse::parse_source(json);
    assert_eq!(list[0].network.as_deref(), Some("http"));
    // the object form is a Clash profile as JSON: mihomo semantics apply
    let obj = r#"{"proxies":[{"name":"j","type":"vmess","server":"d.com","port":443,"uuid":"u","network":"http","http-opts":{"path":["/j"]}}]}"#;
    let list = parse::parse_source(obj);
    assert_eq!(list[0].network.as_deref(), Some("http1"));
    // headers.Host may be a plain string
    let json = r#"[{"type":"vmess","server":"c.com","port":443,"uuid":"u","network":"http","http-opts":{"path":"/c","headers":{"Host":"cdn.c"}}}]"#;
    let list = parse::parse_source(json);
    assert_eq!(list[0].http.as_ref().unwrap().host, "cdn.c");
    // Clash round trip: http1 survives as http1 with path and host
    let clash_profile = format::to_clash(std::slice::from_ref(&h1));
    let back = parse::parse_source(&clash_profile);
    assert_eq!(back[0].network.as_deref(), Some("http1"), "{clash_profile}");
    assert_eq!(back[0].http.as_ref().unwrap().path, "/a");
    assert_eq!(back[0].http.as_ref().unwrap().host, "cdn.a");
    assert_eq!(back[0].http.as_ref().unwrap().method, "GET");
    assert!(
        back[0]
            .http
            .as_ref()
            .unwrap()
            .headers
            .contains_key("X-Test")
    );
}

#[test]
fn vmess_link_uses_only_the_active_transport_options() {
    let body = r#"{"v":"2","ps":"n","add":"h.com","port":"443","id":"u","aid":"0","net":"ws","path":"/w","host":"cdn.w","tls":"tls","sni":"h.com"}"#;
    let link = format!("vmess://{}", parse::b64_encode(body));
    let mut p = parse::parse_link(&link).unwrap();
    // a stale http-opts (dedup merged it, or a Clash profile had both keys)
    p.http = Some(crate::model::HttpOpts {
        path: "/h2".into(),
        host: "cdn.h2".into(),
        ..Default::default()
    });
    let out = format::link(&p).unwrap();
    let raw = parse::b64_decode(out.trim_start_matches("vmess://")).unwrap();
    let v: serde_json::Value = serde_json::from_slice(&raw).unwrap();
    assert_eq!(v["net"], "ws");
    assert_eq!(v["path"], "/w");
    assert_eq!(v["host"], "cdn.w");
    // and the other way round: an h2 node ignores a stale ws-opts
    let hbody = r#"{"v":"2","ps":"n","add":"h.com","port":"443","id":"u","aid":"0","net":"h2","path":"/h2","host":"cdn.h2","tls":"tls","sni":"h.com"}"#;
    let mut h = parse::parse_link(&format!("vmess://{}", parse::b64_encode(hbody))).unwrap();
    h.ws = Some(crate::model::WsOpts {
        path: "/stale".into(),
        headers: [("Host".to_string(), serde_json::json!("stale.host"))]
            .into_iter()
            .collect(),
    });
    let out = format::link(&h).unwrap();
    let raw = parse::b64_decode(out.trim_start_matches("vmess://")).unwrap();
    let v: serde_json::Value = serde_json::from_slice(&raw).unwrap();
    assert_eq!(v["net"], "h2");
    assert_eq!(v["path"], "/h2");
    assert_eq!(v["host"], "cdn.h2");
}

#[test]
fn dedup_keeps_http_transport_options() {
    let mut bare = parse::parse_link(VLESS).unwrap();
    bare.network = Some("http".into());
    bare.http = None;
    let mut with = bare.clone();
    with.http = Some(crate::model::HttpOpts {
        path: "/b".into(),
        host: "cdn.b.com".into(),
        ..Default::default()
    });
    let out = crate::engine::dedup_pool(vec![bare, with]);
    assert_eq!(out.len(), 1);
    assert_eq!(out[0].http.as_ref().unwrap().path, "/b");
    assert_eq!(out[0].http.as_ref().unwrap().host, "cdn.b.com");
    // an unprobeable copy (h2 is skipped by Xray) never shadows a probeable
    // one of the same node
    let mut h2 = out[0].clone();
    h2.network = Some("http".into());
    h2.http = Some(crate::model::HttpOpts {
        path: "/h2".into(),
        host: String::new(),
        ..Default::default()
    });
    let mut ws = h2.clone();
    ws.network = Some("ws".into());
    ws.ws = Some(crate::model::WsOpts {
        path: "/w".into(),
        ..Default::default()
    });
    let out = crate::engine::dedup_pool(vec![h2, ws]);
    assert_eq!(out.len(), 1);
    assert_eq!(out[0].network.as_deref(), Some("ws"));
    assert_eq!(out[0].ws.as_ref().unwrap().path, "/w");
}

#[test]
fn singbox_http_transport_round_trips_as_a_source() {
    let body = r#"{"v":"2","ps":"n","add":"h.com","port":"443","id":"u","aid":"0","net":"h2","path":"/h2path","host":"cdn.example.com","tls":"tls","sni":"h.com"}"#;
    let link = format!("vmess://{}", parse::b64_encode(body));
    let p = parse::parse_link(&link).unwrap();
    let sb = format::to_singbox(std::slice::from_ref(&p));
    let back = parse::parse_source(&sb);
    let h2 = back
        .iter()
        .find(|q| q.http.is_some())
        .expect("the http transport was not read back");
    assert_eq!(h2.http.as_ref().unwrap().path, "/h2path");
    assert_eq!(h2.http.as_ref().unwrap().host, "cdn.example.com");
}

#[test]
fn clash_and_singbox_skip_h2_for_protocols_without_it() {
    let t = parse::parse_link("trojan://pw@h.com:443?security=tls&type=h2&path=%2Ft#t-h2").unwrap();
    assert_eq!(t.network.as_deref(), Some("h2"));
    // mihomo trojan has no h2 transport: emitting it would silently use TCP
    let clash = format::to_clash(std::slice::from_ref(&t));
    assert!(!clash.contains("t-h2"), "{clash}");
    // sing-box does support the http transport on trojan
    let v: serde_json::Value =
        serde_json::from_str(&format::to_singbox(std::slice::from_ref(&t))).unwrap();
    assert_eq!(v["outbounds"].as_array().unwrap().len(), 3);
    assert_eq!(v["outbounds"][1]["transport"]["type"], "http");
    // ... but not on shadowsocks, where the node is skipped
    let mut ss = parse::parse_link("ss://YWVzLTEyOC1nY206cHc@h.com:8388#ss").unwrap();
    ss.network = Some("http".into());
    ss.http = Some(crate::model::HttpOpts {
        path: "/s".into(),
        host: String::new(),
        ..Default::default()
    });
    let v: serde_json::Value =
        serde_json::from_str(&format::to_singbox(std::slice::from_ref(&ss))).unwrap();
    assert_eq!(v["outbounds"].as_array().unwrap().len(), 2);
}

#[test]
fn clash_http_host_header_wins_over_the_host_field() {
    let yaml = "proxies:\n  - {name: n, type: vmess, server: n.com, port: 443, uuid: u, network: http, http-opts: {host: [ignored.host], headers: {Host: [real.host]}}}\n";
    let list = parse::parse_source(yaml);
    assert_eq!(list.len(), 1, "{list:?}");
    let clash = format::to_clash(&list);
    // mihomo reads the vhost from headers.Host, so it must survive the export
    assert!(clash.contains("real.host"), "{clash}");
    assert!(!clash.contains("ignored.host"), "{clash}");
}

#[test]
fn null_transport_options_do_not_drop_the_proxy() {
    let yaml = "proxies:\n  - {name: n, type: vmess, server: n.com, port: 443, uuid: u, network: http, http-opts: {method: null, path: null, host: null, headers: null}}\n";
    let list = parse::parse_source(yaml);
    assert_eq!(list.len(), 1, "{list:?}");
    let h = list[0].http.as_ref().unwrap();
    assert_eq!(h.path, "/");
    assert!(h.host.is_empty() && h.method.is_empty() && h.headers.is_empty());
}

#[test]
fn backup_and_restore_round_trip() {
    let data = temp_dir("subd_test_backup_data");
    std::fs::write(data.join("registry.json"), r#"{"entries":{}}"#).unwrap();
    std::fs::write(
        data.join("main.json"),
        r#"[{"type":"vless","server":"a.com","port":443}]"#,
    )
    .unwrap();
    std::fs::write(data.join("main.2026-12-21T00-00-00Z.json"), "[]").unwrap();
    // probe configs carry credentials and temp files are in-flight writes:
    // neither is state
    std::fs::write(data.join("cfg_1_2_3.json"), "secret probe config").unwrap();
    std::fs::write(data.join("main.json.1.2.tmp"), "partial").unwrap();
    // a stray manifest in the data dir must not become a state file (the
    // backup's own manifest would overwrite it and never verify)
    std::fs::write(data.join("manifest.json"), "not a manifest").unwrap();
    let target = temp_dir("subd_test_backup_target");
    let lock = crate::lock::DataLock::acquire(&data).unwrap();
    let b = crate::backup::create(&data, Some(&target)).unwrap();
    assert!(b.join("manifest.json").exists());
    for f in [
        "registry.json",
        "main.json",
        "main.2026-12-21T00-00-00Z.json",
    ] {
        assert!(b.join(f).exists(), "missing {f}");
    }
    assert!(!b.join("cfg_1_2_3.json").exists());
    assert!(!b.join("main.json.1.2.tmp").exists());
    // the backup's manifest is the real one
    assert!(
        serde_json::from_str::<serde_json::Value>(
            &std::fs::read_to_string(b.join("manifest.json")).unwrap()
        )
        .unwrap()
        .get("files")
        .is_some()
    );
    // the lock file is runtime state: never backed up, and a restore refuses
    // while the lock is held
    assert!(!b.join("subd.lock").exists());
    let err = crate::backup::restore(&data, &b).unwrap_err();
    assert!(err.contains("another subd process"), "{err}");
    drop(lock);
    // two backups in the same second do not overwrite each other
    let b2 = crate::backup::create_at(&data, Some(&target), "2026-12-22T00:00:00Z").unwrap();
    let b3 = crate::backup::create_at(&data, Some(&target), "2026-12-22T00:00:00Z").unwrap();
    assert_ne!(b2, b3);
    // change the state, then restore
    std::fs::write(data.join("main.json"), "changed").unwrap();
    std::fs::remove_file(data.join("registry.json")).unwrap();
    let msg = crate::backup::restore(&data, &b).unwrap();
    assert!(msg.contains("restored 3 file(s)"), "{msg}");
    assert!(
        std::fs::read_to_string(data.join("main.json"))
            .unwrap()
            .contains("a.com")
    );
    assert!(data.join("registry.json").exists());
    // the replaced state was kept first, so the restore is reversible
    let kept: Vec<_> = std::fs::read_dir(data.join("backups"))
        .unwrap()
        .flatten()
        .collect();
    assert_eq!(kept.len(), 1);
    assert_eq!(
        std::fs::read_to_string(kept[0].path().join("main.json")).unwrap(),
        "changed"
    );
}

#[test]
fn backup_refuses_a_non_utf8_state_file_name() {
    let data = temp_dir("subd_test_backup_badname");
    std::fs::write(data.join("registry.json"), "{}").unwrap();
    // a lossy name would be written to the manifest and disk: it could
    // collide with another file and the backup would not restore
    #[cfg(unix)]
    let bad = {
        use std::os::unix::ffi::OsStrExt;
        std::ffi::OsStr::from_bytes(b"bad\xff.json").to_os_string()
    };
    #[cfg(windows)]
    let bad = {
        use std::os::windows::ffi::OsStringExt;
        // an unpaired surrogate: a legal NTFS name that is not valid UTF-8
        std::ffi::OsString::from_wide(&[0x62, 0x61, 0x64, 0xD800, 0x2e, 0x6a, 0x73, 0x6f, 0x6e])
    };
    std::fs::write(data.join(&bad), "x").unwrap();
    let target = temp_dir("subd_test_backup_badname_target");
    let err = crate::backup::create(&data, Some(&target)).unwrap_err();
    assert!(err.contains("not valid UTF-8"), "{err}");
    // the partial copy is removed, not left behind as an invalid backup
    assert_eq!(std::fs::read_dir(&target).unwrap().count(), 0);
}

#[test]
fn restore_prunes_the_pre_restore_copy() {
    let data = temp_dir("subd_test_restore_keep");
    std::fs::write(data.join("registry.json"), "{}").unwrap();
    let target = temp_dir("subd_test_restore_keep_src");
    let b = crate::backup::create_at(&data, Some(&target), "2026-12-22T00:00:00Z").unwrap();
    // an old copy and a future-dated one (newer than the pre-restore copy):
    // without protecting it, the pre-restore copy would be pruned
    let old = crate::backup::create_at(&data, None, "2026-12-20T00:00:00Z").unwrap();
    let future = crate::backup::create_at(&data, None, "2030-01-01T00:00:00Z").unwrap();
    let msg = crate::backup::restore_keep(&data, &b, 1).unwrap();
    assert!(msg.contains("previous state"), "{msg}");
    // the pre-restore copy counts like any other backup, but is never the one
    // deleted: keep=1 leaves it next to the newer future copy
    let names: Vec<String> = std::fs::read_dir(data.join(crate::backup::BACKUPS_DIR))
        .unwrap()
        .flatten()
        .map(|e| e.file_name().to_string_lossy().into_owned())
        .collect();
    assert_eq!(names.len(), 2, "{names:?}");
    assert!(future.exists());
    assert!(!old.exists());
}

#[test]
fn restore_into_a_missing_data_dir() {
    let data = temp_dir("subd_test_backup_missing_src");
    std::fs::write(data.join("registry.json"), "{}").unwrap();
    let target = temp_dir("subd_test_backup_missing_target");
    let b = crate::backup::create(&data, Some(&target)).unwrap();
    let fresh = temp_path("subd_test_backup_missing_dst");
    let _ = std::fs::remove_dir_all(&fresh);
    let msg = crate::backup::restore(&fresh, &b).unwrap();
    assert!(msg.contains("restored 1 file(s)"), "{msg}");
    assert_eq!(
        std::fs::read_to_string(fresh.join("registry.json")).unwrap(),
        "{}"
    );
}

#[test]
fn restore_refuses_a_tampered_or_unsafe_backup() {
    let data = temp_dir("subd_test_backup_bad");
    std::fs::write(data.join("registry.json"), "{}").unwrap();
    let target = temp_dir("subd_test_backup_bad_target");
    let b = crate::backup::create(&data, Some(&target)).unwrap();
    // a changed file no longer matches the manifest - same size, so this fails
    // only because the hash is checked
    std::fs::write(b.join("registry.json"), "[]").unwrap();
    let err = crate::backup::restore(&data, &b).unwrap_err();
    assert!(err.contains("corrupt"), "{err}");
    // nothing was written, and no pre-restore backup was made
    assert_eq!(
        std::fs::read_to_string(data.join("registry.json")).unwrap(),
        "{}"
    );
    assert!(!data.join("backups").exists());
    let good = std::fs::read_to_string(b.join("manifest.json")).unwrap();
    let restore_with = |m: &str| {
        std::fs::write(b.join("manifest.json"), m).unwrap();
        crate::backup::restore(&data, &b).unwrap_err()
    };
    // a manifest that tries to escape the data dir
    assert!(
        restore_with(&good.replace("\"registry.json\"", "\"../subd-escape-test.json\""))
            .contains("unsafe")
    );
    // a Windows device name resolves to a device, not a file
    assert!(restore_with(&good.replace("\"registry.json\"", "\"NUL\"")).contains("unsafe"));
    // a probe config is not state
    assert!(
        restore_with(&good.replace("\"registry.json\"", "\"cfg_1_2_3.json\""))
            .contains("not a state file")
    );
    // the runtime lock is not state either
    assert!(
        restore_with(&good.replace("\"registry.json\"", "\"subd.lock\""))
            .contains("not a state file")
    );
    // an unknown manifest version
    assert!(
        restore_with(&good.replace("\"version\": 1", "\"version\": 2")).contains("unsupported")
    );
    // a file listed twice
    let mut dup: serde_json::Value = serde_json::from_str(&good).unwrap();
    let first = dup["files"][0].clone();
    dup["files"].as_array_mut().unwrap().push(first);
    assert!(restore_with(&dup.to_string()).contains("duplicate"));
    // a non-regular file where the manifest expects one is corrupt, and it is
    // never read (a FIFO or a huge file would hang or exhaust memory)
    std::fs::remove_file(b.join("registry.json")).unwrap();
    std::fs::create_dir(b.join("registry.json")).unwrap();
    assert!(restore_with(&good).contains("corrupt"));
    // a file the manifest lists but the backup does not have
    std::fs::remove_dir(b.join("registry.json")).unwrap();
    assert!(restore_with(&good).contains("incomplete"));
    // a manifest that is not a regular file is never read (it could be a FIFO)
    std::fs::remove_file(b.join("manifest.json")).unwrap();
    std::fs::create_dir(b.join("manifest.json")).unwrap();
    assert!(
        crate::backup::restore(&data, &b)
            .unwrap_err()
            .contains("regular file")
    );
    assert!(!std::env::temp_dir().join("subd-escape-test.json").exists());
    assert!(!data.join("backups").exists());
}

#[test]
fn restore_refuses_a_manifest_that_claims_huge_files() {
    let data = temp_dir("subd_test_restore_huge");
    std::fs::write(data.join("registry.json"), "{}").unwrap();
    let target = temp_dir("subd_test_restore_huge_target");
    let b = crate::backup::create(&data, Some(&target)).unwrap();
    let mut v: serde_json::Value =
        serde_json::from_str(&std::fs::read_to_string(b.join("manifest.json")).unwrap()).unwrap();
    // a sparse file would match this size without using disk
    v["files"][0]["size"] = serde_json::json!(1u64 << 40);
    std::fs::write(b.join("manifest.json"), v.to_string()).unwrap();
    let err = crate::backup::restore(&data, &b).unwrap_err();
    assert!(err.contains("too large"), "{err}");
}

#[test]
fn prune_backups_keeps_the_newest_valid() {
    let dir = temp_dir("subd_test_backup_prune");
    let target = temp_dir("subd_test_backup_prune_target");
    std::fs::write(dir.join("a.json"), "a").unwrap();
    // created out of name order: the recorded stamp orders them
    for stamp in [
        "2026-12-22T00:00:00Z",
        "2026-12-20T00:00:00Z",
        "2026-12-21T00:00:00Z",
    ] {
        crate::backup::create_at(&dir, Some(&target), stamp).unwrap();
    }
    // foreign entries are not ours to delete
    std::fs::create_dir_all(target.join("not-a-backup")).unwrap();
    std::fs::write(target.join("stray.txt"), "x").unwrap();
    // a manifest whose file is missing is not valid: never deleted
    let torn_target = temp_dir("subd_test_backup_prune_torn");
    let torn = crate::backup::create_at(&dir, Some(&torn_target), "2026-12-19T00:00:00Z").unwrap();
    std::fs::remove_file(torn.join("a.json")).unwrap();
    assert_eq!(
        crate::backup::prune_backups(&torn_target, 1, None).unwrap(),
        0
    );
    assert!(torn.exists());
    // 0 = off, keep >= count = nothing to do, a missing root is no error
    assert_eq!(crate::backup::prune_backups(&target, 0, None).unwrap(), 0);
    assert_eq!(crate::backup::prune_backups(&target, 5, None).unwrap(), 0);
    assert_eq!(
        crate::backup::prune_backups(&target.join("nope"), 2, None).unwrap(),
        0
    );
    assert_eq!(crate::backup::prune_backups(&target, 2, None).unwrap(), 1);
    let names = |root: &std::path::Path| -> std::collections::BTreeSet<String> {
        std::fs::read_dir(root)
            .unwrap()
            .flatten()
            .map(|e| e.file_name().to_string_lossy().to_string())
            .filter(|n| n.starts_with("subd-backup-"))
            .collect()
    };
    let want: std::collections::BTreeSet<String> = [
        "subd-backup-2026-12-21T00-00-00Z",
        "subd-backup-2026-12-22T00-00-00Z",
    ]
    .iter()
    .map(|s| s.to_string())
    .collect();
    assert_eq!(names(&target), want);
    assert!(target.join("not-a-backup").exists());
    assert!(target.join("stray.txt").exists());
    // same recorded second: the numeric suffix decides, "-11" is the newest
    for _ in 0..11 {
        crate::backup::create_at(&dir, Some(&target), "2026-12-23T00:00:00Z").unwrap();
    }
    crate::backup::prune_backups(&target, 1, None).unwrap();
    assert_eq!(
        names(&target),
        ["subd-backup-2026-12-23T00-00-00Z-11"]
            .iter()
            .map(|s| s.to_string())
            .collect()
    );
    // the protected copy survives even when it is the oldest
    let t2 = temp_dir("subd_test_backup_prune_protect");
    let first = crate::backup::create_at(&dir, Some(&t2), "2026-12-20T00:00:00Z").unwrap();
    crate::backup::create_at(&dir, Some(&t2), "2026-12-21T00:00:00Z").unwrap();
    assert_eq!(
        crate::backup::prune_backups(&t2, 1, Some(&first)).unwrap(),
        0
    );
    assert!(first.exists());
    // snapshot_keep prunes, and never the copy it just made
    let t3 = temp_dir("subd_test_backup_snapshot_keep");
    let (p1, _) = crate::backup::snapshot_keep(&dir, Some(&t3), 0).unwrap();
    let (p2, locked) = crate::backup::snapshot_keep(&dir, Some(&t3), 0).unwrap();
    assert!(locked && p1.exists() && p2.exists());
    let (p3, _) = crate::backup::snapshot_keep(&dir, Some(&t3), 1).unwrap();
    assert!(p3.exists());
    assert_eq!(names(&t3).len(), 1);
}

#[test]
fn backups_text_lists_newest_first_and_marks_invalid() {
    let dir = temp_dir("subd_test_backups_text");
    let target = temp_dir("subd_test_backups_text_target");
    std::fs::write(dir.join("a.json"), "a").unwrap();
    for stamp in ["2026-12-20T00:00:00Z", "2026-12-22T00:00:00Z"] {
        crate::backup::create_at(&dir, Some(&target), stamp).unwrap();
    }
    std::fs::create_dir_all(target.join("broken")).unwrap();
    let text = crate::engine::backups_text(&target).unwrap();
    assert!(text.contains("subd-backup-2026-12-20T00-00-00Z"), "{text}");
    assert!(text.contains("INVALID"), "{text}");
    assert!(text.contains("broken"), "{text}");
    // newest first, invalid last
    assert!(
        text.find("2026-12-22").unwrap() < text.find("2026-12-20").unwrap(),
        "{text}"
    );
    assert!(
        text.find("INVALID").unwrap() > text.find("2026-12-20").unwrap(),
        "{text}"
    );
    // same-second copies: the numeric suffix puts the newer one first
    crate::backup::snapshot_keep(&dir, Some(&target), 0).unwrap();
    let (newest, _) = crate::backup::snapshot_keep(&dir, Some(&target), 0).unwrap();
    let first = crate::backup::list(&target).unwrap().remove(0);
    assert_eq!(first.name, newest.file_name().unwrap().to_string_lossy());
    // an unreadable root is an error, not "no backups"
    let not_a_dir = target.join("stray.txt");
    std::fs::write(&not_a_dir, "x").unwrap();
    assert!(crate::backup::list(&not_a_dir).is_err());
    assert!(crate::engine::backups_text(&not_a_dir).is_err());
    // a missing root is just empty
    assert!(
        crate::engine::backups_text(&target.join("nope"))
            .unwrap()
            .contains("no backups")
    );
    // names Windows would normalize to another dir, and device names, are refused
    for bad in ["subd-backup-x.", "subd-backup-x ", "NUL", "..", "a/b"] {
        assert!(crate::backup::resolve(&target, bad).is_err(), "{bad}");
    }
}

#[test]
fn reload_keeps_the_last_good_config() {
    let dir = temp_dir(&format!("subd_test_reload-{}", std::process::id()));
    let path = dir.join("config.json");
    let good = r#"{"sources":[{"name":"s","url":"https://e.com/sub"}],"collection":"good"}"#;
    std::fs::write(&path, good).unwrap();
    let p = path.to_string_lossy().into_owned();
    let mut cfg = crate::config::load_result(&p).unwrap();
    assert_eq!(cfg.collection, "good");
    // every broken shape keeps the good config: bad JSON, an empty file, a
    // missing file, an empty source list and an unusable collection name
    for body in [
        Some("{not json"),
        Some(""),
        None,
        // a different collection name: without the empty-sources guard this
        // would be applied
        Some(r#"{"sources":[],"collection":"empty"}"#),
        Some(r#"{"sources":[{"name":"s","url":"https://e.com/sub"}],"collection":"a/b"}"#),
    ] {
        match body {
            Some(body) => std::fs::write(&path, body).unwrap(),
            None => std::fs::remove_file(&path).unwrap(),
        }
        crate::config::reload_into(&p, &mut cfg);
        assert_eq!(cfg.collection, "good", "{body:?}");
    }
    // a duplicate collection name and a filter that matches no source are
    // refused too (their artifact would be overwritten / always empty)
    for body in [
        r#"{"sources":[{"name":"s","url":"https://e.com/sub"}],"collections":[{"name":"a"},{"name":"A"}]}"#,
        r#"{"sources":[{"name":"s","url":"https://e.com/sub"}],"collections":[{"name":"a","tags":["nope"]}]}"#,
    ] {
        std::fs::write(&path, body).unwrap();
        crate::config::reload_into(&p, &mut cfg);
        assert!(cfg.collections.is_empty(), "{body}");
        assert_eq!(cfg.collection, "good", "{body}");
    }
    // a valid edit is applied, including a restart-only field (applied with a
    // warning, not rejected)
    std::fs::write(
        &path,
        r#"{"sources":[{"name":"s","url":"https://e.com/sub"}],"collection":"new","listen":"127.0.0.1:18082","data_dir":"moved"}"#,
    )
    .unwrap();
    crate::config::reload_into(&p, &mut cfg);
    assert_eq!(cfg.collection, "new");
    assert_eq!(cfg.listen, "127.0.0.1:18082");
    // data_dir does not change under a running server: the engine would write
    // where nothing is served
    assert_eq!(cfg.data_dir, "data");
}

#[test]
fn wait_reloading_picks_up_a_fixed_config() {
    let dir = temp_dir(&format!("subd_test_wait_reload-{}", std::process::id()));
    let path = dir.join("config.json");
    let good = r#"{"sources":[{"name":"s","url":"https://e.com/sub"}],"collection":"good"}"#;
    std::fs::write(&path, good).unwrap();
    let p = path.to_string_lossy().into_owned();
    let mut cfg = crate::config::load_result(&p).unwrap();
    let stop = std::sync::atomic::AtomicBool::new(false);
    // a broken edit written during the wait keeps the config and does not end it
    let p2 = p.clone();
    std::thread::spawn(move || {
        std::thread::sleep(std::time::Duration::from_millis(300));
        std::fs::write(&p2, "{broken").unwrap();
    });
    let started = std::time::Instant::now();
    let early = crate::config::wait_reloading(&p, &mut cfg, 2, &stop, 1);
    assert!(!early);
    assert_eq!(cfg.collection, "good");
    assert!(started.elapsed() >= std::time::Duration::from_secs(2));
    // a fixed file written during the wait is applied and ends it
    let p2 = p.clone();
    std::thread::spawn(move || {
        std::thread::sleep(std::time::Duration::from_millis(300));
        std::fs::write(
            &p2,
            r#"{"sources":[{"name":"s","url":"https://e.com/sub"}],"collection":"fixed"}"#,
        )
        .unwrap();
    });
    // a generous window: on a loaded machine the writer thread may be delayed
    let early = crate::config::wait_reloading(&p, &mut cfg, 30, &stop, 1);
    assert!(early, "the fixed config was not picked up");
    assert_eq!(cfg.collection, "fixed");
    // a stop flag ends the wait immediately
    stop.store(true, std::sync::atomic::Ordering::SeqCst);
    let started = std::time::Instant::now();
    assert!(!crate::config::wait_reloading(&p, &mut cfg, 60, &stop, 1));
    assert!(started.elapsed() < std::time::Duration::from_secs(2));
}

#[test]
fn non_utf8_backup_ids_round_trip() {
    #[cfg(unix)]
    let raw = {
        use std::os::unix::ffi::OsStrExt;
        std::ffi::OsStr::from_bytes(b"weird-\xff").to_os_string()
    };
    #[cfg(windows)]
    let raw = {
        use std::os::windows::ffi::OsStringExt;
        // an unpaired surrogate: not expressible as UTF-8
        std::ffi::OsString::from_wide(&[0x0077, 0xD800, 0x0064])
    };
    let id = crate::backup::entry_id(&raw);
    assert!(id.starts_with("hex:"), "{id}");
    assert_eq!(crate::backup::name_of(&id).unwrap(), raw);
    // a decoded id is untrusted: parent dirs and separators; on Windows also
    // device names (on unix they are ordinary names)
    #[cfg(unix)]
    let bad = ["hex:2e2e", "hex:612f62"];
    #[cfg(windows)]
    let bad = ["hex:002e002e", "hex:0061002f0062", "hex:004e0055004c"];
    for id in bad {
        assert!(crate::backup::name_of(id).is_err(), "{id}");
    }
    // a separator is rejected by the component check even for non-UTF-8 names
    #[cfg(unix)]
    assert!(crate::backup::name_of("hex:612fff62").is_err());
    #[cfg(windows)]
    assert!(crate::backup::name_of("hex:0061002fd800").is_err());
    // malformed encodings are refused, not panics
    assert!(crate::backup::name_of("hex:zz").is_err());
    assert!(crate::backup::name_of("hex:").is_err());
    assert!(crate::backup::name_of("hex:0").is_err());
    assert!(crate::backup::name_of("hex:0é0").is_err());
    // plain ids keep the old rules
    assert!(crate::backup::name_of("subd-backup-x").is_ok());
    assert!(crate::backup::name_of("a/b").is_err());
    // a literal name that looks like an id is encoded, so its id never decodes
    // to a *different* name; on Windows the ':' is then refused as an ADS
    let literal = std::ffi::OsString::from("hex:00ff");
    let id = crate::backup::entry_id(&literal);
    assert!(id.starts_with("hex:") && id != "hex:00ff", "{id}");
    #[cfg(unix)]
    assert_eq!(crate::backup::name_of(&id).unwrap(), literal);
    #[cfg(windows)]
    assert!(crate::backup::name_of(&id).is_err(), "{id}");
}

#[cfg(unix)]
#[test]
fn non_utf8_backup_entry_is_listed_and_removable() {
    use std::os::unix::ffi::OsStrExt;
    let root = temp_dir("subd_test_nonutf8_backup");
    let name = std::ffi::OsStr::from_bytes(b"weird-\xff");
    std::fs::create_dir(root.join(name)).unwrap();
    std::fs::write(root.join(name).join("manifest.json"), "{}").unwrap();
    let list = crate::backup::list(&root).unwrap();
    assert_eq!(list.len(), 1, "{list:?}");
    assert_eq!(list[0].name, "weird-\u{fffd}");
    assert!(list[0].id.starts_with("hex:"), "{}", list[0].id);
    let path = crate::backup::resolve(&root, &list[0].id).unwrap();
    assert_eq!(path.file_name().unwrap(), name);
    crate::backup::remove(&root, &list[0].id).unwrap();
    assert!(!root.join(name).exists());
}

#[test]
fn a_bad_baseline_url_is_reported_once() {
    // a failed request through the node (000) may be the node, not the URL
    assert!(!crate::xray::warn_bad_baseline("000"));
    // a real HTTP code is reported once, not per node
    assert!(crate::xray::warn_bad_baseline("200"));
    assert!(!crate::xray::warn_bad_baseline("200"));
    // a new sweep reports a still broken URL again
    crate::xray::reset_baseline_warning();
    assert!(crate::xray::warn_bad_baseline("200"));
}

#[test]
fn wait_port_waits_for_a_slow_listener() {
    let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let port = l.local_addr().unwrap().port();
    drop(l);
    // nobody listens: the timeout is respected
    let started = std::time::Instant::now();
    assert!(!crate::xray::wait_port(
        port,
        std::time::Duration::from_millis(300),
        &mut || false
    ));
    assert!(started.elapsed() >= std::time::Duration::from_millis(300));
    // a listener that appears later is found
    let t = std::thread::spawn(move || {
        std::thread::sleep(std::time::Duration::from_millis(200));
        let l = std::net::TcpListener::bind(("127.0.0.1", port)).unwrap();
        std::thread::sleep(std::time::Duration::from_millis(500));
        drop(l);
    });
    let started = std::time::Instant::now();
    assert!(crate::xray::wait_port(
        port,
        std::time::Duration::from_secs(3),
        &mut || false
    ));
    // it connected as soon as the listener existed, not after the timeout
    assert!(started.elapsed() < std::time::Duration::from_secs(3));
    t.join().unwrap();
    // an exited child ends the wait at once
    let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let port = l.local_addr().unwrap().port();
    drop(l);
    let started = std::time::Instant::now();
    assert!(!crate::xray::wait_port(
        port,
        std::time::Duration::from_secs(3),
        &mut || true
    ));
    assert!(started.elapsed() < std::time::Duration::from_secs(1));
}

#[test]
fn unknown_config_keys_are_reported() {
    let raw = r#"{"sources":[],"token_fil":"t","test":{"worker":4,"workers":8}}"#;
    assert_eq!(
        crate::config::unknown_keys(raw),
        ["token_fil", "test.worker"]
    );
    // the objects inside the top-level arrays too
    let raw = r#"{"sources":[{"name":"s","url":"https://e","tag":["x"]}],"collections":[{"name":"c","source":["s"]}],"services":[{"name":"n","link":"u"}]}"#;
    assert_eq!(
        crate::config::unknown_keys(raw),
        [
            "sources[0].tag",
            "collections[0].source",
            "services[0].link"
        ]
    );
    // the shipped example is clean
    let raw = std::fs::read_to_string("config.example.json").unwrap();
    assert!(crate::config::unknown_keys(&raw).is_empty(), "{raw}");
}

#[test]
fn every_config_key_is_known() {
    // one entry per field of Config and TestSettings: dropping one from the
    // known lists (a false warning on every valid config) fails here
    let raw = r#"{"sources":[],"data_dir":"d","listen":"l","token_file":null,
        "collection":"c","services":[],
        "test":{"workers":1,"max_nodes":0,"timeout_sec":1,"xray_bin":"x","check_url":"u","main_echo":"m"},
        "collections":[],"interval_hours":1,"registry_keep_days":1,"registry_max_fails":1,
        "artifact_history":1,"backup_keep":1,"formats":{},"geo_api":"g"}"#;
    let unknown = crate::config::unknown_keys(raw);
    assert!(unknown.is_empty(), "{unknown:?}");
}

#[test]
fn detached_children_still_spawn() {
    // the flags only change the process group; a bad creation flag would make
    // spawn fail, which this catches
    let mut cmd = if cfg!(windows) {
        let mut c = std::process::Command::new("cmd");
        c.args(["/C", "exit 3"]);
        c
    } else {
        let mut c = std::process::Command::new("sh");
        c.args(["-c", "exit 3"]);
        c
    };
    crate::xray::detached(&mut cmd);
    let status = cmd
        .spawn()
        .expect("spawn with the detached flags")
        .wait()
        .unwrap();
    assert_eq!(status.code(), Some(3));
}

#[test]
fn cheap_problem_flags_dead_daemon_configs() {
    let cfg = |body: &str| -> crate::config::Config { serde_json::from_str(body).unwrap() };
    assert!(crate::config::cheap_problem(&cfg(r#"{"sources":[]}"#)).is_some());
    assert!(
        crate::config::cheap_problem(&cfg(
            r#"{"sources":[{"name":"s","url":"https://e.com"}],"collection":"a/b"}"#
        ))
        .is_some()
    );
    assert!(
        crate::config::cheap_problem(&cfg(
            r#"{"sources":[{"name":"s","url":"https://e.com"}],"collection":"main"}"#
        ))
        .is_none()
    );
    // a baseline request without a URL can never succeed
    assert!(
        crate::config::cheap_problem(&cfg(
            r#"{"sources":[{"name":"s","url":"https://e.com"}],"test":{"check_url":" "}}"#
        ))
        .is_some()
    );
    // duplicate collection names write one artifact
    assert!(
        crate::config::cheap_problem(&cfg(
            r#"{"sources":[{"name":"s","url":"https://e.com"}],"collections":[{"name":"a"},{"name":"A"}]}"#
        ))
        .is_some()
    );
    // a filter that matches no source keeps the collection empty
    assert!(
        crate::config::cheap_problem(&cfg(
            r#"{"sources":[{"name":"s","url":"https://e.com"}],"collections":[{"name":"a","tags":["nope"]}]}"#
        ))
        .is_some()
    );
    // a matching tag filter is fine
    assert!(
        crate::config::cheap_problem(&cfg(
            r#"{"sources":[{"name":"s","url":"https://e.com","tags":["eu"]}],"collections":[{"name":"a","tags":["eu"]}]}"#
        ))
        .is_none()
    );
    // a duplicate source name breaks filters, unique counts and metrics labels
    assert!(
        crate::config::cheap_problem(&cfg(
            r#"{"sources":[{"name":"s","url":"https://a.com"},{"name":"s","url":"https://b.com"}]}"#
        ))
        .is_some()
    );
    // an empty one groups every unnamed source together
    assert!(
        crate::config::cheap_problem(&cfg(r#"{"sources":[{"name":"","url":"https://a.com"}]}"#))
            .is_some()
    );
}

#[test]
fn build_keeps_the_previous_pool_when_nothing_parses() {
    use std::io::{Read, Write};
    let dir = temp_dir("subd_test_build_empty");
    let old = r#"[{"type":"vless","server":"old.com","port":443,"uuid":"u","tls":true}]"#;
    std::fs::write(dir.join("pool.json"), old).unwrap();
    // a source that answers 200 but with nothing parsable, twice
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    let t = std::thread::spawn(move || {
        for _ in 0..2 {
            let Some(mut s) = accept_within(&listener) else {
                return;
            };
            let mut buf = [0u8; 2048];
            let _ = s.read(&mut buf);
            let body = "<html>not a subscription</html>";
            let resp = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                body.len(),
                body
            );
            let _ = s.write_all(resp.as_bytes());
        }
    });
    let cfg: crate::config::Config = serde_json::from_str(&format!(
        r#"{{"sources":[{{"name":"local","url":"http://127.0.0.1:{}/sub"}}],"data_dir":"{}"}}"#,
        addr.port(),
        dir.to_string_lossy().replace('\\', "/")
    ))
    .unwrap();
    assert!(crate::engine::build(&cfg).is_err());
    // a successful fetch that parsed nothing did not replace the good pool
    assert_eq!(std::fs::read_to_string(dir.join("pool.json")).unwrap(), old);
    let side: serde_json::Value =
        serde_json::from_str(&std::fs::read_to_string(dir.join("sources.json")).unwrap()).unwrap();
    // the source really succeeded; otherwise the old all-failed guard would
    // keep the pool too and the test would prove nothing
    assert_eq!(side["sources"][0]["failed"], false);
    assert_eq!(side["sources"][0]["parsed"], 0);
    assert_eq!(side["pool_kept"], true);
    // deleting it is the documented way to accept an empty pool
    std::fs::remove_file(dir.join("pool.json")).unwrap();
    // the empty pool is written, but a build with no nodes is still a failure
    assert!(crate::engine::build(&cfg).is_err());
    t.join().unwrap();
    assert_eq!(
        std::fs::read_to_string(dir.join("pool.json")).unwrap(),
        "[]"
    );
}

#[test]
fn build_fetches_sources_in_parallel_and_isolates_failures() {
    use std::io::{Read, Write};
    use std::sync::{Arc, Condvar, Mutex};

    // Two good sources must be in flight at the same time. A rendezvous with a
    // timeout turns "sequential" into a failing flag instead of a flaky
    // duration assertion.
    struct Rendezvous {
        arrived: Mutex<usize>,
        cv: Condvar,
    }
    impl Rendezvous {
        fn wait(&self) -> bool {
            let mut n = self.arrived.lock().unwrap();
            *n += 1;
            self.cv.notify_all();
            let deadline = std::time::Instant::now() + std::time::Duration::from_secs(2);
            while *n < 2 {
                let left = deadline.saturating_duration_since(std::time::Instant::now());
                if left.is_zero() {
                    return false;
                }
                let (guard, _) = self.cv.wait_timeout(n, left).unwrap();
                n = guard;
            }
            true
        }
    }

    let rv = Arc::new(Rendezvous {
        arrived: Mutex::new(0),
        cv: Condvar::new(),
    });
    let concurrent = Arc::new(Mutex::new(Vec::new()));
    let mut urls = Vec::new();
    let mut handles = Vec::new();
    for i in 0..2 {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        urls.push(format!(
            "http://127.0.0.1:{}/sub",
            listener.local_addr().unwrap().port()
        ));
        let rv = Arc::clone(&rv);
        let concurrent = Arc::clone(&concurrent);
        handles.push(std::thread::spawn(move || {
            let Some(mut s) = accept_within(&listener) else {
                return;
            };
            let mut buf = [0u8; 2048];
            let _ = s.read(&mut buf);
            let ok = rv.wait();
            concurrent.lock().unwrap().push(ok);
            let body = format!("vless://u{i}@h{i}.com:443?security=tls#n{i}");
            let resp = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                body.len(),
                body
            );
            let _ = s.write_all(resp.as_bytes());
        }));
    }
    // a third source fails: it must not abort the others
    let bad = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let bad_url = format!("http://127.0.0.1:{}/sub", bad.local_addr().unwrap().port());
    handles.push(std::thread::spawn(move || {
        let Some(mut s) = accept_within(&bad) else {
            return;
        };
        let mut buf = [0u8; 2048];
        let _ = s.read(&mut buf);
        let _ = s.write_all(
            b"HTTP/1.1 500 Internal Server Error\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
        );
    }));

    let dir = temp_dir("subd_test_build_parallel");
    let cfg: crate::config::Config = serde_json::from_str(&format!(
        r#"{{"sources":[{{"name":"a","url":"{}"}},{{"name":"bad","url":"{}"}},{{"name":"b","url":"{}"}}],"data_dir":"{}"}}"#,
        urls[0],
        bad_url,
        urls[1],
        dir.to_string_lossy().replace('\\', "/")
    ))
    .unwrap();
    crate::engine::build(&cfg).unwrap();
    for h in handles {
        h.join().unwrap();
    }
    let flags = concurrent.lock().unwrap();
    assert_eq!(flags.len(), 2);
    assert!(
        flags.iter().all(|f| *f),
        "fetches were not concurrent: {flags:?}"
    );
    // the failed source did not take the others down
    let pool: Vec<crate::model::Proxy> =
        serde_json::from_str(&std::fs::read_to_string(dir.join("pool.json")).unwrap()).unwrap();
    assert_eq!(pool.len(), 2, "{pool:?}");
    let side: serde_json::Value =
        serde_json::from_str(&std::fs::read_to_string(dir.join("sources.json")).unwrap()).unwrap();
    assert_eq!(side["sources"][0]["parsed"], 1);
    assert_eq!(side["sources"][1]["failed"], true);
    assert_eq!(side["sources"][2]["parsed"], 1);
}

#[test]
fn ident_includes_the_protocol_and_its_credentials() {
    let mk = |body: &str| -> crate::model::Proxy { serde_json::from_str(body).unwrap() };
    let vless = mk(r#"{"type":"vless","server":"h.com","port":443,"uuid":"u"}"#);
    let vmess = mk(r#"{"type":"vmess","server":"h.com","port":443,"uuid":"u"}"#);
    assert_ne!(vless.ident(), vmess.ident());
    // the same node listed twice keeps one identity: metadata is merged
    let vless_tls = mk(r#"{"type":"vless","server":"h.com","port":443,"uuid":"u","tls":true}"#);
    assert_eq!(vless.ident(), vless_tls.ident());
    // the cipher is part of a shadowsocks identity, tuic needs both credentials
    let ss = |c: &str| {
        mk(&format!(
            r#"{{"type":"ss","server":"h.com","port":1,"password":"p","cipher":"{c}"}}"#
        ))
    };
    assert_ne!(
        ss("aes-128-gcm").ident(),
        ss("chacha20-ietf-poly1305").ident()
    );
    let tuic = |pw: &str| {
        mk(&format!(
            r#"{{"type":"tuic","server":"h.com","port":1,"uuid":"u","password":"{pw}"}}"#
        ))
    };
    assert_ne!(tuic("p1").ident(), tuic("p2").ident());
}

#[test]
fn registry_migrates_old_identities() {
    let dir = temp_dir("subd_test_reg_ident_migration");
    let path = dir.join("registry.json");
    // schema 2 used `uuid|password @ server : port`
    std::fs::write(
        &path,
        // the second key was hand-edited/legacy: it is the same node, so the
        // two entries collapse and the better tested one survives (here the
        // one processed second, i.e. the incoming branch)
        r#"{"_schema":2,
          "u@h.com:443":{"wins":5,"fails":0,"proxy":{"type":"vless","server":"h.com","port":443,"uuid":"u"}},
          "legacy-u@h.com:443":{"wins":3,"fails":1,"proxy":{"type":"vless","server":"h.com","port":443,"uuid":"u"}},
          "pw@h.com:8388":{"wins":2,"proxy":{"type":"ss","server":"h.com","port":8388,"password":"pw","cipher":"aes-128-gcm"}},
          "orphan@h.com:1":{"wins":9}}"#,
    )
    .unwrap();
    let reg = crate::registry::Registry::load(&path).unwrap();
    let vless = reg
        .entries
        .get("vless:u@h.com:443")
        .expect("vless entry not migrated");
    assert_eq!((vless.wins, vless.fails), (5, 0));
    assert!(reg.entries.contains_key("ss:aes-128-gcm:pw@h.com:8388"));
    // an entry without a proxy cannot be rekeyed: it is kept as it was
    assert!(reg.entries.contains_key("orphan@h.com:1"));
    assert_eq!(reg.entries.len(), 3);
    // saving writes the new schema and the new keys
    reg.save(&path).unwrap();
    let raw: serde_json::Value =
        serde_json::from_str(&std::fs::read_to_string(&path).unwrap()).unwrap();
    assert_eq!(raw["_schema"].as_u64(), Some(3));
    assert!(raw.get("vless:u@h.com:443").is_some(), "{raw}");
    assert!(raw.get("u@h.com:443").is_none(), "{raw}");
}

#[test]
fn registry_schema_3_is_not_migrated_again() {
    let dir = temp_dir("subd_test_reg_schema3");
    let path = dir.join("registry.json");
    // a current file can still carry an old-looking key (hand edit, downgrade)
    std::fs::write(
        &path,
        r#"{"_schema":3,"u@h.com:443":{"wins":2,"proxy":{"type":"vless","server":"h.com","port":443,"uuid":"u"}}}"#,
    )
    .unwrap();
    let reg = crate::registry::Registry::load(&path).unwrap();
    // already current: no rekey
    assert!(reg.entries.contains_key("u@h.com:443"));
    assert_eq!(reg.entries.len(), 1);
    reg.save(&path).unwrap();
    let raw: serde_json::Value =
        serde_json::from_str(&std::fs::read_to_string(&path).unwrap()).unwrap();
    assert!(raw.get("u@h.com:443").is_some(), "{raw}");
}

#[test]
fn save_never_downgrades_a_newer_schema() {
    let dir = temp_path("subd_test_reg_schema4");
    std::fs::create_dir_all(&dir).unwrap();
    let path = dir.join("registry.json");
    std::fs::write(
        &path,
        r#"{"_schema":4,"u@h.com:443":{"wins":1,"v4_field":true}}"#,
    )
    .unwrap();
    let reg = crate::registry::Registry::load(&path).unwrap();
    reg.save(&path).unwrap();
    let raw: serde_json::Value =
        serde_json::from_str(&std::fs::read_to_string(&path).unwrap()).unwrap();
    // writing 3 would make the next version re-run its v4 migration on v4 data
    assert_eq!(raw["_schema"].as_u64(), Some(4), "{raw}");
    assert_eq!(raw["u@h.com:443"]["v4_field"], true, "{raw}");
}

#[test]
fn resolve_ip_caches_and_bounds_lookups() {
    use std::sync::Arc;
    use std::sync::atomic::{AtomicUsize, Ordering};
    let count = Arc::new(AtomicUsize::new(0));
    let host = format!("cache-{}.invalid", std::process::id());
    // a found address is cached: the second lookup is never called
    let c = Arc::clone(&count);
    assert_eq!(
        crate::xray::resolve_with(&host, move |_| {
            c.fetch_add(1, Ordering::SeqCst);
            vec!["10.0.0.1".to_string()]
        }),
        ["10.0.0.1"]
    );
    let c = Arc::clone(&count);
    assert_eq!(
        crate::xray::resolve_with(&host, move |_| {
            c.fetch_add(1, Ordering::SeqCst);
            vec!["10.0.0.2".to_string()]
        }),
        ["10.0.0.1"]
    );
    assert_eq!(count.load(Ordering::SeqCst), 1);
    // a failure is cached for the TTL too (no immediate retry)
    let host = format!("fail-{}.invalid", std::process::id());
    let c = Arc::clone(&count);
    assert_eq!(
        crate::xray::resolve_with(&host, move |_| {
            c.fetch_add(1, Ordering::SeqCst);
            Vec::new()
        }),
        Vec::<String>::new()
    );
    let c = Arc::clone(&count);
    assert_eq!(
        crate::xray::resolve_with(&host, move |_| {
            c.fetch_add(1, Ordering::SeqCst);
            vec!["10.0.0.3".to_string()]
        }),
        Vec::<String>::new()
    );
    assert_eq!(count.load(Ordering::SeqCst), 2);
    // concurrent calls for one host run a single lookup; the waiter reuses it
    let host = format!("flight-{}.invalid", std::process::id());
    let c = Arc::clone(&count);
    let (started_tx, started_rx) = std::sync::mpsc::channel();
    let first = {
        let host = host.clone();
        std::thread::spawn(move || {
            crate::xray::resolve_with(&host, move |_| {
                c.fetch_add(1, Ordering::SeqCst);
                let _ = started_tx.send(());
                std::thread::sleep(std::time::Duration::from_millis(500));
                vec!["10.0.0.9".to_string()]
            })
        })
    };
    // wait until the lookup really runs instead of racing a sleep
    started_rx
        .recv_timeout(std::time::Duration::from_secs(5))
        .expect("the lookup did not start");
    let c = Arc::clone(&count);
    let second = crate::xray::resolve_with(&host, move |_| {
        c.fetch_add(1, Ordering::SeqCst);
        vec!["10.0.0.8".to_string()]
    });
    assert_eq!(second, ["10.0.0.9"]);
    assert_eq!(first.join().unwrap(), ["10.0.0.9"]);
    assert_eq!(count.load(Ordering::SeqCst), 3);
}

#[test]
fn a_stuck_lookup_is_not_retried_into_a_second_thread() {
    use std::sync::Arc;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::time::{Duration, Instant};
    let host = format!("stuck-{}.invalid", std::process::id());
    let count = Arc::new(AtomicUsize::new(0));
    let (started_tx, started_rx) = std::sync::mpsc::channel();
    let (finish_tx, finish_rx) = std::sync::mpsc::channel::<()>();
    let c = Arc::clone(&count);
    let first = {
        let host = host.clone();
        std::thread::spawn(move || {
            crate::xray::resolve_with_ttl(
                &host,
                move |_| {
                    c.fetch_add(1, Ordering::SeqCst);
                    let _ = started_tx.send(());
                    let _ = finish_rx.recv();
                    vec!["10.0.0.9".to_string()]
                },
                Duration::from_millis(200),
                Duration::from_millis(100),
            )
        })
    };
    started_rx
        .recv_timeout(Duration::from_secs(5))
        .expect("the lookup did not start");
    // the first call gives up after its bounded wait and marks the host stuck
    assert!(first.join().unwrap().is_empty());
    // past the retry TTL the cache is gone, but the resolver thread still runs:
    // a second call must return at once instead of waiting for it, and no
    // second thread may be spawned
    std::thread::sleep(Duration::from_millis(150));
    let (tx, rx) = std::sync::mpsc::channel();
    let c = Arc::clone(&count);
    let host2 = host.clone();
    std::thread::spawn(move || {
        let ip = crate::xray::resolve_with_ttl(
            &host2,
            move |_| {
                c.fetch_add(1, Ordering::SeqCst);
                vec!["10.0.0.8".to_string()]
            },
            Duration::from_millis(200),
            Duration::from_millis(100),
        );
        let _ = tx.send(ip);
    });
    let t = Instant::now();
    let got = rx
        .recv_timeout(Duration::from_secs(2))
        .expect("the second call waited for the stuck thread");
    assert!(got.is_empty());
    assert!(
        t.elapsed() < Duration::from_millis(300),
        "waited {:?}",
        t.elapsed()
    );
    assert_eq!(count.load(Ordering::SeqCst), 1, "a second lookup ran");
    // once the stuck lookup really ends, the host is resolved again
    let _ = finish_tx.send(());
    let deadline = Instant::now() + Duration::from_secs(5);
    loop {
        let c = Arc::clone(&count);
        let ip = crate::xray::resolve_with_ttl(
            &host,
            move |_| {
                c.fetch_add(1, Ordering::SeqCst);
                vec!["10.0.0.10".to_string()]
            },
            Duration::from_millis(200),
            Duration::from_millis(100),
        );
        if ip == ["10.0.0.10"] {
            break;
        }
        assert!(
            Instant::now() < deadline,
            "the stuck mark was never cleared"
        );
        std::thread::sleep(Duration::from_millis(20));
    }
}

#[test]
fn nodes_lists_the_registry_without_credentials() {
    let dir = temp_dir("subd_test_nodes_cmd");
    let mut reg = crate::registry::Registry::default();
    let p =
        parse::parse_link("vless://11111111-2222-3333-4444-555555555555@h.com:443?security=tls#n")
            .unwrap();
    reg.entries.insert(
        p.ident(),
        crate::registry::Entry {
            proxy: Some(p),
            last_test: "2026-12-22T00:00:00Z".into(),
            last_epoch: 2,
            wins: 4,
            fails: 1,
            services: vec!["YouTube".into()],
            latency: 120,
            routing: Some(serde_json::json!({"main_exit": "1.2.3.4"})),
            ..Default::default()
        },
    );
    reg.geo.insert("1.2.3.4".into(), "SE".into());
    // its key sorts first in the registry map, so only the sort puts it last
    let old = parse::parse_link(
        "vless://00000000-0000-0000-0000-000000000000@old.com:443?security=tls#o",
    )
    .unwrap();
    reg.entries.insert(
        old.ident(),
        crate::registry::Entry {
            proxy: Some(old),
            last_epoch: 1,
            fails: 9,
            ..Default::default()
        },
    );
    // legacy entries without a proxy: only a real host:port tail is shown
    reg.entries.insert(
        "legacy@legacy.com:8443".into(),
        crate::registry::Entry {
            last_epoch: 0,
            wins: 1,
            ..Default::default()
        },
    );
    reg.entries.insert(
        "malformed@secret-tail".into(),
        crate::registry::Entry {
            last_epoch: 0,
            wins: 1,
            ..Default::default()
        },
    );
    reg.save(&dir.join("registry.json")).unwrap();
    // an entry a newer version wrote: kept verbatim but not parseable
    let mut file: serde_json::Value =
        serde_json::from_str(&std::fs::read_to_string(dir.join("registry.json")).unwrap()).unwrap();
    file["future-entry"] = serde_json::json!(42);
    // a tail with a colon and a number is still not a host
    file["x@secret:443"] = serde_json::json!(42);
    std::fs::write(dir.join("registry.json"), file.to_string()).unwrap();
    // the pool and the published artifacts are matched by identity
    let h =
        parse::parse_link("vless://11111111-2222-3333-4444-555555555555@h.com:443?security=tls#n")
            .unwrap();
    std::fs::write(
        dir.join("main.json"),
        serde_json::to_string(std::slice::from_ref(&h)).unwrap(),
    )
    .unwrap();
    std::fs::write(dir.join("extra.json"), serde_json::to_string(&[h]).unwrap()).unwrap();
    let o = parse::parse_link(
        "vless://00000000-0000-0000-0000-000000000000@old.com:443?security=tls#o",
    )
    .unwrap();
    std::fs::write(dir.join("pool.json"), serde_json::to_string(&[o]).unwrap()).unwrap();
    let cfg: crate::config::Config = serde_json::from_str(&format!(
        r#"{{"sources":[],"collections":[{{"name":"main"}},{{"name":"extra"}}],"data_dir":"{}"}}"#,
        dir.to_string_lossy().replace('\\', "/")
    ))
    .unwrap();
    let text = crate::engine::nodes(&cfg, 50);
    assert!(text.contains("registry: 4 node(s)"), "{text}");
    let row = |host: &str| {
        text.lines()
            .find(|l| l.contains(host))
            .unwrap_or_default()
            .to_string()
    };
    // every collection once, in a deterministic order
    assert!(row("h.com").contains("extra,main"), "{}", row("h.com"));
    assert!(row("old.com").contains("pool"), "{}", row("old.com"));
    assert!(row("legacy.com").contains("legacy.com:8443"), "{text}");
    // the exit IP with the country from the geo cache
    assert!(row("h.com").contains("1.2.3.4 SE"), "{}", row("h.com"));
    // an unparsable entry is listed (its key is redacted like any other)
    assert!(
        text.contains("unparsed registry entries: 2 (kept verbatim)"),
        "{text}"
    );
    // a malformed key's tail could be a password: never printed
    assert!(!text.contains("secret"), "{text}");
    assert!(text.contains("(endpoint hidden)"), "{text}");
    // an unreadable artifact is reported, not silently shown as absent
    std::fs::write(dir.join("extra.json"), "{broken").unwrap();
    let text = crate::engine::nodes(&cfg, 50);
    assert!(text.contains("warning: extra.json: unreadable"), "{text}");
    assert!(text.contains("h.com:443"), "{text}");
    assert!(text.contains("YouTube"), "{text}");
    // never the credentials the registry key contains
    assert!(!text.contains("11111111-2222"), "{text}");
    assert!(!text.contains("00000000-0000"), "{text}");
    // newest first although the old key sorts first in the map
    assert!(
        text.find("h.com").unwrap() < text.find("old.com").unwrap(),
        "{text}"
    );
    // the limit truncates
    let short = crate::engine::nodes(&cfg, 1);
    assert!(short.contains("h.com:443"), "{short}");
    assert!(!short.contains("old.com"), "{short}");
    assert!(short.contains("... 3 more"), "{short}");
}

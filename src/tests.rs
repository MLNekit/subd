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
    let p = parse::parse_link("trojan://pw@h.com:443?sni=h.com&allowInsecure=1#x").unwrap();
    assert!(!p.is_secure());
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
        "🇩🇪 | все"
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
    assert_eq!(
        ob["settings"]["vnext"][0]["users"][0]["flow"],
        "xtls-rprx-vision"
    );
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
fn metrics_render_from_data_dir() {
    let dir = std::env::temp_dir().join("subd_test_metrics");
    std::fs::create_dir_all(&dir).unwrap();
    std::fs::write(
        dir.join("report.json"),
        r#"{"pool": 100, "up": 7, "duration_sec": 12, "checked_at_epoch": 1700000000, "services": {"YouTube": 5, "Telegram": 3}}"#,
    )
    .unwrap();
    std::fs::write(
        dir.join("sources.json"),
        r#"{"sources": [{"name": "agg-a", "parsed": 10, "failed": false}, {"name": "agg-b", "parsed": 0, "failed": true}]}"#,
    )
    .unwrap();
    let text = crate::metrics::render(&dir);
    assert!(text.contains("subd_pool_nodes 100"));
    assert!(text.contains("subd_up_nodes 7"));
    assert!(text.contains("subd_service_nodes{service=\"YouTube\"} 5"));
    assert!(text.contains("subd_last_sweep_timestamp_seconds 1700000000"));
    assert!(text.contains("subd_source_parsed_nodes{source=\"agg-a\"} 10"));
    assert!(text.contains("subd_source_failed{source=\"agg-b\"} 1"));
    let empty = std::env::temp_dir().join("subd_test_metrics_empty");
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
    let dir = std::env::temp_dir().join("subd_test_history");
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
    crate::check::prune_history(&dir, "col", 3);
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
}

#[test]
fn registry_migrates_old_layout() {
    let dir = std::env::temp_dir().join("subd_test_reg");
    std::fs::create_dir_all(&dir).unwrap();
    let path = dir.join("registry.json");
    std::fs::write(
        &path,
        r#"{"u@h.com:443":{"wins":2,"fails":0},"_geo":{"1.2.3.4":"SE"}}"#,
    )
    .unwrap();
    let reg = crate::registry::Registry::load(&path);
    assert_eq!(reg.entries.len(), 1);
    assert_eq!(reg.geo.get("1.2.3.4").map(String::as_str), Some("SE"));
    reg.save(&path);
    let raw: serde_json::Value =
        serde_json::from_str(&std::fs::read_to_string(&path).unwrap()).unwrap();
    assert_eq!(raw["_schema"], crate::registry::SCHEMA_VERSION);
    // the saved file loads back with the same content
    let reg2 = crate::registry::Registry::load(&path);
    assert_eq!(reg2.entries.len(), 1);
    assert_eq!(reg2.geo.len(), 1);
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
}

#[test]
fn atomic_write_round_trip() {
    let p = std::env::temp_dir().join("subd_atomic_test.json");
    crate::fsutil::write_atomic(&p, b"hello").unwrap();
    assert_eq!(std::fs::read_to_string(&p).unwrap(), "hello");
    crate::fsutil::write_atomic(&p, b"world").unwrap();
    assert_eq!(std::fs::read_to_string(&p).unwrap(), "world");
}

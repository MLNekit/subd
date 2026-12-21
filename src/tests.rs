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

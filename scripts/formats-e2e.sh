#!/bin/sh
# Validate the generated client formats with the real clients: mihomo for the
# Clash YAML and sing-box for the sing-box JSON (the Xray configs are checked
# by e2e-local.sh against the real Xray). Both are downloaded when not on PATH.
#
# Needs: a Linux subd binary, curl, tar, gzip. The published sing-box builds
# are glibc, so run it on a glibc distribution (a musl subd binary runs there
# too). One-shot recipe with Docker:
#
#   docker run --rm -v "$PWD:/src" -v subd-e2e-target:/target -w /src \
#     -e CARGO_TARGET_DIR=/target rust:alpine sh -c \
#     "apk add --no-cache curl ca-certificates tar gzip >/dev/null && \
#      cargo build -q --bin subd"
#   docker run --rm -v "$PWD:/src:ro" -v subd-e2e-target:/target:ro \
#     debian:trixie-slim sh -c \
#     "apt-get update >/dev/null && apt-get install -y curl ca-certificates tar gzip >/dev/null && \
#      sh /src/scripts/formats-e2e.sh /target/debug/subd"
#
# Exits 0 only when both clients accept the output.
set -eu
SUBD="${1:?usage: formats-e2e.sh <linux-subd-binary>}"

WORK=$(mktemp -d)
trap 'rm -rf "$WORK"' EXIT

# one proxy per protocol/transport shape, plus hostile display names
cat >"$WORK/artifact.json" <<'EOF'
[
 {"type":"vless","server":"a.com","port":443,"uuid":"11111111-2222-3333-4444-555555555555","tls":true,"sni":"a.com","network":"ws","ws-opts":{"path":"/ws","headers":{"Host":"cdn.a.com"}},"name":"vless ws"},
 {"type":"vless","server":"b.com","port":443,"uuid":"11111111-2222-3333-4444-555555555555","tls":true,"sni":"b.com","reality-opts":{"public-key":"jNXHt1yRo0vDuchQlIP6Z0ZvjT3KtzVI-T4E7RoLJS0","short-id":"ab12"},"flow":"xtls-rprx-vision","name":"vless reality"},
 {"type":"vmess","server":"c.com","port":443,"uuid":"11111111-2222-3333-4444-555555555555","tls":true,"sni":"c.com","cipher":"zero","network":"grpc","grpc-opts":{"grpc-service-name":"svc"},"name":"vmess grpc"},
 {"type":"vmess","server":"d.com","port":443,"uuid":"11111111-2222-3333-4444-555555555555","tls":true,"network":"http","http-opts":{"path":"/h2","host":"cdn.d.com"},"name":"vmess h2"},
 {"type":"trojan","server":"e.com","port":443,"password":"pw","tls":true,"sni":"e.com","network":"ws","ws-opts":{"path":"/t"},"name":"trojan ws"},
 {"type":"ss","server":"f.com","port":8388,"cipher":"aes-128-gcm","password":"pw","name":"ss"},
 {"type":"hysteria2","server":"g.com","port":443,"password":"pw","tls":true,"sni":"g.com","alpn":["h3"],"name":"hy2"},
 {"type":"tuic","server":"h.com","port":443,"uuid":"11111111-2222-3333-4444-555555555555","password":"pw","tls":true,"sni":"h.com","name":"tuic"},
 {"type":"anytls","server":"i.com","port":443,"password":"pw","tls":true,"sni":"i.com","name":"anytls"},
 {"type":"vless","server":"j.com","port":443,"uuid":"11111111-2222-3333-4444-555555555555","tls":true,"sni":"j.com","network":"xhttp","xhttp-opts":{"path":"/x","mode":"auto"},"name":"vless xhttp"},
 {"type":"vless","server":"k.com","port":443,"uuid":"11111111-2222-3333-4444-555555555555","tls":true,"sni":"k.com","network":"httpupgrade","ws-opts":{"path":"/hu"},"name":"vless httpupgrade"},
 {"type":"vless","server":"l.com","port":443,"uuid":"11111111-2222-3333-4444-555555555555","tls":true,"sni":"l.com","name":"a\"b # c: d\u2028e\u2029f\ufeffg"}
]
EOF
"$SUBD" export clash "$WORK/artifact.json" >"$WORK/clash.yaml"
"$SUBD" export singbox "$WORK/artifact.json" >"$WORK/singbox.json"
# pin what the fixture covers: a silent skip would leave a valid but shorter
# config that both clients still accept
# (the keys are sorted, so an entry does not always start with `name`: count
# the items of the proxies section)
proxies=$(awk '/^proxies:/{f=1;next} f&&/^[^ ]/{f=0} f&&/^  - /{n++} END{print n+0}' \
    "$WORK/clash.yaml")
[ "$proxies" -eq 12 ] || {
    echo "clash: $proxies proxies, expected 12" >&2
    exit 1
}
outs=$(grep -c '"server":' "$WORK/singbox.json")
[ "$outs" -eq 10 ] || {
    echo "singbox: $outs outbounds, expected 10 (xhttp and httpupgrade are skipped)" >&2
    exit 1
}

MIHOMO="${MIHOMO_BIN:-mihomo}"
if ! command -v "$MIHOMO" >/dev/null 2>&1; then
    tag=$(curl -sI https://github.com/MetaCubeX/mihomo/releases/latest |
        grep -i '^location' | sed 's/.*tag\///' | tr -d '\r')
    asset=$(curl -s "https://github.com/MetaCubeX/mihomo/releases/expanded_assets/$tag" |
        grep -o 'mihomo-linux-amd64-v[0-9.]*\.gz' | head -1)
    echo "downloading mihomo ($asset)..."
    curl -sL -o "$WORK/mihomo.gz" \
        "https://github.com/MetaCubeX/mihomo/releases/download/$tag/$asset"
    gzip -d "$WORK/mihomo.gz"
    chmod +x "$WORK/mihomo"
    MIHOMO="$WORK/mihomo"
fi
"$MIHOMO" -v | head -1
mkdir -p "$WORK/mihomo-dir"
# the exit code survives the pipe this way (a rejected YAML must fail)
mh_out=$("$MIHOMO" -t -d "$WORK/mihomo-dir" -f "$WORK/clash.yaml" 2>&1) || {
    echo "$mh_out" | tail -5
    echo "mihomo rejected the Clash YAML" >&2
    exit 1
}
echo "$mh_out" | tail -1

SINGBOX="${SINGBOX_BIN:-sing-box}"
if ! command -v "$SINGBOX" >/dev/null 2>&1; then
    tag=$(curl -sI https://github.com/SagerNet/sing-box/releases/latest |
        grep -i '^location' | sed 's/.*tag\///' | tr -d '\r')
    ver=${tag#v}
    echo "downloading sing-box ($tag)..."
    curl -sL -o "$WORK/sb.tgz" \
        "https://github.com/SagerNet/sing-box/releases/download/$tag/sing-box-$ver-linux-amd64.tar.gz"
    tar xzf "$WORK/sb.tgz" -C "$WORK"
    SINGBOX=$(find "$WORK" -name sing-box -type f | head -1)
fi
"$SINGBOX" version | head -1
"$SINGBOX" check -c "$WORK/singbox.json"

echo "formats e2e: ok"

#!/bin/sh
# The whole local journey against real components: build from a local source,
# probe through a real Xray server, serve the artifact in every client format,
# rotate history, roll back, back up, damage and restore. It has caught real
# breaks (removed nested outbound settings, allowInsecure).
#
# Needs: a Linux subd binary, curl, unzip, python3; downloads Xray when it is
# not on PATH. One-shot recipe on a machine with Docker:
#
#   docker run --rm -v "$PWD:/src" -v subd-e2e-target:/target -w /src \
#     -e CARGO_TARGET_DIR=/target rust:alpine sh -c \
#     "apk add --no-cache curl unzip ca-certificates python3 >/dev/null && \
#      cargo build -q --bin subd && sh scripts/e2e-local.sh /target/debug/subd"
#
# Exits 0 only when every step succeeded.
set -eu
SUBD="${1:?usage: e2e-local.sh <linux-subd-binary>}"
XRAY="${XRAY_BIN:-xray}"
if ! command -v "$XRAY" >/dev/null 2>&1; then
    # the release asset names are per architecture (verified to exist)
    case "$(uname -m)" in
        x86_64 | amd64) asset=Xray-linux-64.zip ;;
        aarch64 | arm64) asset=Xray-linux-arm64-v8a.zip ;;
        armv7l | armv7) asset=Xray-linux-arm32-v7a.zip ;;
        armv6l) asset=Xray-linux-arm32-v6.zip ;;
        *)
            echo "no Xray asset for $(uname -m): set XRAY_BIN" >&2
            exit 1
            ;;
    esac
    echo "downloading Xray ($asset)..."
    curl -sL -o /tmp/xray.zip \
        "https://github.com/XTLS/Xray-core/releases/latest/download/$asset"
    unzip -q -o /tmp/xray.zip -d /tmp/xray-bin
    XRAY=/tmp/xray-bin/xray
fi
"$XRAY" version | head -1

WORK=$(mktemp -d)
DATA="$WORK/data"
mkdir -p "$DATA"
HTTP_PORT=18081
PROXY_PORT=18443
SERVE_PORT=18080
UUID=11111111-2222-3333-4444-555555555555
PID_HTTP=""
PID_XRAY=""
PID_SERVE=""
cleanup() {
    for p in "$PID_HTTP" "$PID_XRAY" "$PID_SERVE"; do
        [ -n "$p" ] && kill "$p" 2>/dev/null || true
    done
    rm -rf "$WORK"
}
trap cleanup EXIT

# wait for a port instead of a fixed sleep (a slow machine must not fail)
wait_port() {
    i=0
    while [ "$i" -lt 50 ]; do
        python3 - "$1" <<'EOF' && return 0
import socket, sys
s = socket.socket()
s.settimeout(0.2)
try:
    s.connect(("127.0.0.1", int(sys.argv[1])))
except OSError:
    sys.exit(1)
EOF
        i=$((i + 1))
        sleep 0.2
    done
    return 1
}

# a local origin: /sub (a source), /204 (baseline), everything else 200
cat >"$WORK/origin.py" <<EOF
from http.server import BaseHTTPRequestHandler, HTTPServer
SUB = b"vless://$UUID@127.0.0.1:1?security=tls&sni=x.com#from-source"
class H(BaseHTTPRequestHandler):
    def do_GET(self):
        if self.path.startswith('/sub'):
            self.send_response(200)
            self.send_header('Content-Length', str(len(SUB)))
            self.end_headers()
            self.wfile.write(SUB)
        else:
            self.send_response(204 if self.path.startswith('/204') else 200)
            self.end_headers()
    def log_message(self, *a): pass
HTTPServer(('127.0.0.1', $HTTP_PORT), H).serve_forever()
EOF
python3 "$WORK/origin.py" &
PID_HTTP=$!
wait_port "$HTTP_PORT" || { echo "the origin did not listen" >&2; exit 1; }

write_config() {
    cat >"$WORK/config.json" <<EOF
{"sources":[{"name":"local","url":"http://127.0.0.1:$HTTP_PORT/sub"}],
 "data_dir":"$DATA","listen":"127.0.0.1:$SERVE_PORT","collection":"main",
 "geo_api":"http://127.0.0.1:$HTTP_PORT/geo",
 "services":[{"name":"$1","url":"http://127.0.0.1:$HTTP_PORT/"}],
 "test":{"check_url":"http://127.0.0.1:$HTTP_PORT/204",
         "main_echo":"http://127.0.0.1:$HTTP_PORT/","timeout_sec":4,
         "xray_bin":"$XRAY","workers":1}}
EOF
}
write_config Local

echo "== build from a local source"
"$SUBD" build "$WORK/config.json"
grep -q "from-source" "$DATA/pool.json" || { echo "the source node is not in the pool" >&2; exit 1; }

# the proxy server; freedom blocks private targets by default since 26.4.15,
# so the local origin needs an explicit allow rule
cat >"$WORK/server.json" <<EOF
{"log": {"loglevel": "warning"},
 "inbounds": [{"listen": "127.0.0.1", "port": $PROXY_PORT, "protocol": "vless",
  "settings": {"clients": [{"id": "$UUID"}], "decryption": "none"}}],
 "outbounds": [{"protocol": "freedom",
   "settings": {"firewall": [{"action": "allow", "ip": ["127.0.0.1/32"]}]}}]}
EOF
# the local server is plaintext, while the pool policy keeps TLS nodes only,
# so the probe phase uses its own pool
cat >"$DATA/pool.json" <<EOF
[{"type":"vless","server":"127.0.0.1","port":$PROXY_PORT,"uuid":"$UUID"}]
EOF
"$XRAY" run -c "$WORK/server.json" >"$WORK/server.log" 2>&1 &
PID_XRAY=$!
wait_port "$PROXY_PORT" || { echo "Xray did not listen" >&2; cat "$WORK/server.log" >&2; exit 1; }

echo "== check through the real Xray server"
"$SUBD" check "$WORK/config.json"
[ -s "$DATA/main.json" ] || { echo "FAILED: no artifact was published" >&2; cat "$WORK/server.log" >&2; exit 1; }
cp "$DATA/main.json" "$WORK/artifact-a.json"

echo "== serve every client format"
"$SUBD" serve "$WORK/config.json" >"$WORK/serve.log" 2>&1 &
PID_SERVE=$!
wait_port "$SERVE_PORT" || { echo "serve did not listen" >&2; cat "$WORK/serve.log" >&2; exit 1; }
base="http://127.0.0.1:$SERVE_PORT/share/col/main"
curl -fsS "$base?target=json" | grep -q '"type"' || { echo "json format" >&2; exit 1; }
curl -fsS "$base?target=b64" | base64 -d 2>/dev/null | grep -q "://" || { echo "b64 format" >&2; exit 1; }
curl -fsS "$base?target=clash" | grep -q "proxies:" || { echo "clash format" >&2; exit 1; }
curl -fsS "$base?target=singbox" | grep -q "outbounds" || { echo "singbox format" >&2; exit 1; }
curl -fsS "http://127.0.0.1:$SERVE_PORT/health" | grep -q ok
echo "4 formats + health ok"

echo "== history and rollback"
# a changed node changes the artifact (the field is kept through the probe),
# so the previous artifact rotates into history
cat >"$DATA/pool.json" <<EOF
[{"type":"vless","server":"127.0.0.1","port":$PROXY_PORT,"uuid":"$UUID","sni":"x.com"}]
EOF
"$SUBD" check "$WORK/config.json"
if cmp -s "$DATA/main.json" "$WORK/artifact-a.json"; then
    echo "the second sweep did not change the artifact" >&2
    exit 1
fi
stamp=$("$SUBD" history "$WORK/config.json" |
    grep -oE '[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}-[0-9]{2}-[0-9]{2}Z' | head -1)
[ -n "$stamp" ] || { echo "no history stamp listed" >&2; "$SUBD" history "$WORK/config.json" >&2; exit 1; }
"$SUBD" rollback main "$stamp" "$WORK/config.json"
cmp -s "$DATA/main.json" "$WORK/artifact-a.json" || { echo "rollback did not restore the artifact" >&2; exit 1; }
echo "rolled back to $stamp"

echo "== backup, damage, restore"
bk=$("$SUBD" backup "$WORK/config.json" "$WORK/bk" | sed -n 's/^backup: //p')
[ -d "$bk" ] || { echo "no backup at $bk" >&2; exit 1; }
echo damaged >"$DATA/main.json"
"$SUBD" restore "$bk" "$WORK/config.json"
cmp -s "$DATA/main.json" "$WORK/artifact-a.json" || { echo "restore did not bring the artifact back" >&2; exit 1; }
"$SUBD" status "$WORK/config.json" >/dev/null

echo "e2e local: ok"

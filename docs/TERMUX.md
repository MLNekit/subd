# Running subd on Android (Termux)

`subd` is a normal Linux binary: on Android it runs inside
[Termux](https://termux.dev/) and serves the subscription to other apps on the
same phone via loopback. No root, no VPN server on the phone - the VPN client
(Happ, Exclave, v2rayNG, ...) just imports `http://127.0.0.1:18081/...`.

## Install

```sh
pkg update
pkg install rust clang curl
# Xray for arm64 (needed for `check`): download the android/arm64 release from
# https://github.com/XTLS/Xray-core/releases and put the binary somewhere:
mkdir -p ~/bin && cp ~/storage/downloads/xray ~/bin/ && chmod +x ~/bin/xray
```

Clone and build:

```sh
git clone <repo> subd && cd subd
cargo build --release
```

## Configure

```sh
cp config.example.json config.json
# listen must be loopback:
#   "listen": "127.0.0.1:18081",
#   "test": { "xray_bin": "/data/data/com.termux/files/home/bin/xray" }
```

## Run

```sh
termux-wake-lock          # keep the CPU awake while serving
./target/release/subd run config.json
```

Then in the VPN client add the subscription:

```
http://127.0.0.1:18081/share/col/all-open-whitelist
```

## Caveats

- Android kills background processes: keep Termux in a foreground notification
  (`termux-wake-lock`) and exclude Termux from battery optimization.
- Loopback is shared between apps, so the VPN client can reach it - but the
  client must be able to import `http://` URLs (most can).
- The sweep is CPU-heavy; on a phone it will be slower than on a server. Use a
  longer `interval_hours` (e.g. 12) and fewer `test.workers` (e.g. 4).
- A proper Android app with a UI and a foreground service is planned as a
  separate project (see ROADMAP).

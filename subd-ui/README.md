# subd-ui

Desktop interface for `subd` (Tauri 2, static frontend - no npm needed).

## What it does

- shows the live status (published nodes, pool, up, services, last sweep);
- edits `config.json` sources (one line per source: `name URL`), with a `.bak` backup;
- starts/stops a local `subd run` engine and tails its log;
- shows the subscription URL to paste into a VPN client.

## Requirements

- Rust toolchain (the repo's `rust-toolchain.toml` applies to `subd/`; this crate has its own lockfile);
- Windows: WebView2 runtime (preinstalled on Windows 10/11);
- Linux: `webkit2gtk-4.1` and friends (`libwebkit2gtk-4.1-dev`, `libgtk-3-dev`);
- macOS: Xcode command line tools.

## Run

```sh
cd subd-ui/src-tauri
cargo run
```

The fields default to `subd/config.json`, `subd/data`, binary `subd` and log
`subd/data/engine.log`; edit them in the window (persisted in localStorage).

## Build installers

```sh
cargo install tauri-cli --version "^2"
cd subd-ui/src-tauri
cargo tauri build       # bundle.active must be enabled in tauri.conf.json
```

Bundles (`deb`, `rpm`, `AppImage`, `dmg`, `msi`, `nsis`) need platform tooling
and icons for every format (`cargo tauri icon icons/icon.png`).

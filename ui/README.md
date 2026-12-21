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
cargo tauri icon icons/icon.png   # generates every icon format
cargo tauri build                # deb/rpm/AppImage, dmg/app, msi/nsis per OS
```

Bundles are produced for the host OS only - Linux bundles on Linux, `.dmg`/`.app`
on macOS, `.msi`/`.exe` (NSIS) on Windows; CI can run the matrix.

Measured on Windows (v1.0.0): `subd_1.0.0_x64_en-US.msi` (2.85 MiB) and
`subd_1.0.0_x64-setup.exe` (NSIS, 1.90 MiB) under
`src-tauri/target/release/bundle/`.

On a tag push CI (`ui-bundle` job) builds the bundles on every OS and attaches
them to the GitHub release. Release `v1.0.0` contains: `subd_1.0.0_x64_en-US.msi`,
`subd_1.0.0_x64-setup.exe`, `subd_1.0.0_aarch64.dmg`, `subd_aarch64.app.tar.gz`,
`subd_1.0.0_amd64.deb`, `subd-1.0.0-1.x86_64.rpm`, `subd_1.0.0_amd64.AppImage`.

## Android

Requirements (verified): JDK 21, Android SDK (platform-tools, platform 35,
build-tools 35.0.0), NDK 30, Rust targets `aarch64-linux-android` (plus the
others via `rustup target add`), and `cargo` on `PATH` (the Gradle plugin looks
for `cargo.bat` on Windows - a one-line shim forwarding to `cargo.exe` fixes it).

```powershell
$env:ANDROID_HOME = "$env:LOCALAPPDATA\Android\Sdk"
$env:NDK_HOME = "$env:ANDROID_HOME\ndk\30.0.16248370"
$env:JAVA_HOME = "C:\Program Files\Java\jdk-21"
cd subd-ui/src-tauri
cargo tauri android init
cargo tauri android build --apk --debug --target aarch64
```

The APK lands in `src-tauri/gen/android/app/build/outputs/apk/`. Only the ABIs
listed in `abiList` (Gradle property) are built; set `abiList=arm64-v8a` to keep
it short. On Android the UI works, but starting the engine needs an embedded
core (planned) - the app cannot spawn the `subd` binary there.


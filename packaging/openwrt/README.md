# OpenWrt package

The package lives here: `Makefile` (OpenWrt package), `files/subd.init` (procd),
`files/subd.config` (UCI service config) and `files/config.json` (subd config).
The Rust binary is cross-built for musl outside the SDK and installed by the
package.

## Build

The SDK is available as the `openwrt/sdk` Docker image (it downloads the SDK for
one target on first use). Verified for the x86_64 snapshot:

```sh
docker run -d --name subd-sdk openwrt/sdk sleep infinity
docker exec -e DOWNLOAD_FILE="openwrt-sdk-.*Linux-x86_64.tar.zst" subd-sdk sh /builder/setup.sh
docker exec subd-sdk sh -c "cd /builder && make defconfig"

# musl binary for the target arch (rust:alpine is musl-based):
docker run --rm -v "$PWD:/src" -w /src rust:alpine cargo build --release --locked
cp target/release/subd packaging/openwrt/subd-x86_64

docker cp packaging/openwrt subd-sdk:/builder/package/subd
docker exec -u 0 subd-sdk chown -R buildbot:buildbot /builder/package/subd
docker exec subd-sdk sh -c "cd /builder && echo 'CONFIG_PACKAGE_subd=y' >> .config && make defconfig && make package/subd/compile V=s"
docker cp subd-sdk:/builder/bin/packages/x86_64/base/subd-1.1.0-r1.apk .
```

Current snapshots package with apk (`.apk`); OpenWrt 24.10 and older use opkg
(`.ipk`) with the same Makefile. `ARCH` in the SDK names the binary:
`SUBD_BIN ?= ./subd-$(ARCH)`, so another target needs its own musl build and the
matching SDK.

Verified targets: `x86_64`, `armsr/armv8` (`aarch64`) and `armsr/armv7` (`arm`).
The aarch64 binary is built under QEMU (`docker run --platform linux/arm64 ...
rust:alpine`) and the arm64 SDK packages it. For armv7 (`rust:alpine` has no
linux/arm/v7 image) Rust is installed into the armv7 SDK container and linked
with the SDK toolchain:

```sh
# once, inside the armsr/armv7 SDK container:
curl --proto '=https' --tlsv1.2 -sSf https://sh.rustup.rs | sh -s -- -y --profile minimal
. $HOME/.cargo/env && rustup target add armv7-unknown-linux-musleabihf

# in the source tree (TC = /builder/staging_dir/toolchain-arm_*_musl_eabi/bin):
TC=/builder/staging_dir/toolchain-arm_cortex-a15+neon-vfpv4_gcc-15.3.0_musl_eabi/bin
export STAGING_DIR=/builder/staging_dir
export CC_armv7_unknown_linux_musleabihf=$TC/arm-openwrt-linux-muslgnueabi-gcc
export AR_armv7_unknown_linux_musleabihf=$TC/arm-openwrt-linux-muslgnueabi-ar
export CARGO_TARGET_ARMV7_UNKNOWN_LINUX_MUSLEABIHF_LINKER=$CC_armv7_unknown_linux_musleabihf
cargo build --release --locked --target armv7-unknown-linux-musleabihf
cp target/armv7-unknown-linux-musleabihf/release/subd packaging/openwrt/subd-arm
```

Other arches (mips...) follow the same pattern with their own SDK and Rust
target.

## On the device

```sh
apk add --allow-untrusted ./subd-1.1.0-r1.apk   # or opkg install ...; needs curl, ca-bundle, xray-core
vi /etc/subd/config.json     # sources, listen, token_file
/etc/init.d/subd enable
/etc/init.d/subd start
```

`/etc/config/subd` controls the service (`enabled`, config path). The data
directory defaults to `/etc/subd/data` (persistent); point `data_dir` at `/tmp`
or USB storage to spare the flash (`artifact_history` is 0 by default on
OpenWrt).

If the SDK should resolve the dependencies too, install the feeds first:
`./scripts/feeds update -a && ./scripts/feeds install -a` before
`make defconfig`.

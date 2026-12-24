# Releasing

How a new GitHub release is cut. The tag triggers everything: CI tests the
tree, builds the desktop bundles and creates the release, then attaches the
portable CLI archives.

## 1. Prepare the tree

- Pick the version (SemVer: `1.1.0` for features and fixes, `2.0.0` for an
  incompatible contract change).
- Bump it in every manifest:

  | File | What |
  |---|---|
  | `Cargo.toml`, `Cargo.lock` | binary crate version |
  | `ui/src-tauri/Cargo.toml`, `ui/src-tauri/Cargo.lock` | GUI crate version |
  | `ui/src-tauri/tauri.conf.json` | installer version |
  | `packaging/arch/PKGBUILD` | `pkgver` |
  | `packaging/homebrew/subd.rb` | release tag in the URL |
  | `packaging/nix/package.nix` | `version` and `rev` |
  | `packaging/guix/subd.scm` | `version` |
  | `packaging/rpm/subd.spec` | `Version` and a changelog entry |
  | `packaging/scoop/subd.json` | `version` and the download URLs |
  | `packaging/winget/*.yaml` | `PackageVersion` and the installer URL |
  | `packaging/openwrt/Makefile` | `PKG_VERSION` |
  | `README.md` | the published Docker image tag |

- In `CHANGELOG.md`, turn `## [Unreleased]` into `## [X.Y.Z] - YYYY-MM-DD`
  and leave an empty `## [Unreleased]` with the Planned pointer.
- Fill the hashes that need the published artifacts only **after** the tag
  exists (see step 4); the manifests carry `TODO` placeholders until then.
- Run `sh scripts/check-release-version.sh`: it fails on a manifest that
  disagrees with `Cargo.toml` or a missing CHANGELOG section, and lists the
  remaining placeholders.

## 2. Verify locally

```sh
cargo fmt --check
cargo clippy --all-targets -- -D warnings
cargo test
cargo build --release --locked
cargo test --manifest-path ui/src-tauri/Cargo.toml
node ui/logic-test.js
docker build -t subd-e2e . && pwsh scripts/docker-e2e.ps1
```

For the Linux test run and the real-client checks see
[../CONTRIBUTING.md](../CONTRIBUTING.md) (`scripts/e2e-local.sh` against a real
Xray, `scripts/formats-e2e.sh` against real mihomo and sing-box).

## 3. Tag and push

```sh
git add -A
git commit -m "release: vX.Y.Z"
git tag -a vX.Y.Z -m "subd vX.Y.Z"
git push origin main vX.Y.Z
```

The `ci` workflow on a tag:

- `ui-bundle` builds the Tauri installers on Linux and Windows (macOS is built
  by hand) and creates the GitHub release with the body from the workflow;
- `release-cli` (after `ui-bundle`) builds and attaches the portable CLI
  archives: `subd-x86_64-unknown-linux-gnu.tar.gz`,
  `subd-aarch64-unknown-linux-gnu.tar.gz`, `subd-x86_64-pc-windows-msvc.zip`
  (the last name is what `packaging/scoop/subd.json` expects).

## 4. After the tag (same day)

These hashes need the published artifacts, so they are filled and committed as
a follow-up:

```sh
# source tarball: Homebrew, Arch, and the Nix source hash
curl -sL https://github.com/MLNekit/subd/archive/refs/tags/vX.Y.Z.tar.gz | sha256sum
# Nix wants SRI: nix hash convert --hash-algo sha256 --to sri <hex>
# Windows archives: Scoop zip and winget MSI (from the release page)
sha256sum subd-x86_64-pc-windows-msvc.zip subd_X.Y.Z_x64_en-US.msi
```

- `packaging/nix/package.nix`: keep `cargoHash` unless dependencies changed
  (a wrong hash is printed by `nix-build`; `hash` is the source tarball).
- Publish the multi-arch Docker image:

  ```sh
  docker buildx build --platform linux/amd64,linux/arm64 \
    -t mlnekit/subd:X.Y.Z -t mlnekit/subd:latest --push .
  ```

- Rebuild the OpenWrt packages per `packaging/openwrt/README.md`.
- Build the macOS bundles (`cargo tauri build` on a Mac) and attach them to the
  release.
- Submit the updated manifests (Homebrew, AUR, winget-pkgs, Scoop bucket).

## 5. Post-release checks

- the release page carries the UI installers and the three CLI archives;
- `curl -sI https://github.com/MLNekit/subd/releases/download/vX.Y.Z/subd-x86_64-unknown-linux-gnu.tar.gz` returns 200;
- `docker run --rm mlnekit/subd:X.Y.Z subd --version` prints `subd X.Y.Z`;
- `sh scripts/check-release-version.sh` reports no mismatches.

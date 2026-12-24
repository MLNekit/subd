# Packaging

Manifests for the common package managers. The release archive is the source
for all of them, so the flow is (the full checklist is in
[../docs/RELEASING.md](../docs/RELEASING.md)):

1. `git tag vX.Y.Z && git push --tags` - CI checks the tree on Linux and
   Windows, builds the Tauri installers and (after they are attached) portable
   CLI archives for Linux x86_64/aarch64 and Windows x86_64 on the GitHub
   release. Packagers that need the source use the tag tarball.
2. Fill the hashes that need the published artifacts (source tarball for
   Homebrew/Arch/Nix, the source hash in Nix, the `.zip`/`.msi` for
   Scoop/winget) and commit the follow-up.
3. Submit to the package index (or use the manifest locally).

| Manager | Platform | File | Status |
|---|---|---|---|
| Debian/Ubuntu `.deb` | Linux | `Cargo.toml` `[package.metadata.deb]` | build with `cargo deb` |
| Arch AUR | Linux | `arch/PKGBUILD` | v1.1.0; fill the source-tarball hash after the tag; ready to submit |
| RPM | Linux | `rpm/subd.spec` | build with `spectool`/`rpmbuild` |
| Homebrew | macOS | `homebrew/subd.rb` | v1.1.0; fill the source-tarball hash after the tag; tap or homebrew-core |
| Nix | NixOS/Linux/macOS | `nix/package.nix` | v1.1.0; fill the source hash after the tag (`cargoHash` unchanged without dependency changes); `nix-build` verified on 1.0.0 (binary runs) |
| Guix | Guix System | `guix/subd.scm` | guix channel (crate inputs need mapping) |
| winget | Windows | `winget/` | v1.1.0 msi; fill `InstallerSha256` after the release build; validated with `winget validate` on 1.0.0; submit to winget-pkgs |
| Scoop | Windows | `scoop/subd.json` | v1.1.0; x64 zip is attached by CI on tag, fill `hash`; arm64 is not built yet |
| OpenWrt | OpenWrt | `openwrt/` (Makefile + procd init + config) | built with the `openwrt/sdk` Docker image (x86_64, aarch64, armv7 and mips_24kc verified; `.apk` on snapshots, `.ipk` on 24.10 and older); depends on `xray-core`, `curl`, `ca-bundle` |
| Docker | any | `docker-compose.yml` | multi-arch via buildx; `scripts/docker-e2e.ps1` checks a built image (HTTP allowlist/token and a clean stop) and runs in CI |
| Termux | Android | `../docs/TERMUX.md` | source build |

Every placeholder (`TODO`, `sha256-...`) must be replaced after the tag; a
manifest with a placeholder is a template, not a working package.

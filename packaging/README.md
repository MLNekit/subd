# Packaging

Manifests for the common package managers. The release archive is the source
for all of them, so the flow is:

1. `git tag vX.Y.Z && git push --tags` (CI builds the binaries for every target).
2. Fill the archive hash (`sha256sum` of the GitHub tarball) in each manifest.
3. Submit to the package index (or use the manifest locally).

| Manager | Platform | File | Status |
|---|---|---|---|
| Debian/Ubuntu `.deb` | Linux | `Cargo.toml` `[package.metadata.deb]` | build with `cargo deb` |
| Arch AUR | Linux | `arch/PKGBUILD` | ready to submit |
| RPM | Linux | `rpm/subd.spec` | build with `spectool`/`rpmbuild` |
| Homebrew | macOS | `homebrew/subd.rb` | tap or homebrew-core |
| Nix | NixOS/Linux/macOS | `nix/package.nix` | flake or nixpkgs |
| Guix | Guix System | `guix/subd.scm` | guix channel (crate inputs need mapping) |
| winget | Windows | `winget/` | submit to winget-pkgs |
| Scoop | Windows | `scoop/subd.json` | bucket |
| Docker | any | `docker-compose.yml` | multi-arch via buildx |
| Termux | Android | `../docs/TERMUX.md` | source build |

Every placeholder (`TODO`, `sha256-...`) must be replaced after the first
release; a manifest with a placeholder is a template, not a working package.

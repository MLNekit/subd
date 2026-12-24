#!/bin/sh
# Check that every manifest carries the version from Cargo.toml and that
# CHANGELOG.md has a dated section for it. Run before tagging:
#   sh scripts/check-release-version.sh
# Remaining TODO placeholders (hashes that need the published tag) are listed
# but do not fail: they are filled after the tag (docs/RELEASING.md).
set -eu
cd "$(dirname "$0")/.."

ver=$(sed -n 's/^version = "\(.*\)"$/\1/p' Cargo.toml | head -1)
if [ -z "$ver" ]; then
    echo "no version in Cargo.toml" >&2
    exit 1
fi
echo "version: $ver"
fail=0

want() {
    file=$1
    literal=$2
    if grep -Fq -- "$literal" "$file"; then
        echo "ok   $file"
    else
        echo "FAIL $file: missing: $literal"
        fail=1
    fi
}

want Cargo.toml "version = \"$ver\""
want ui/src-tauri/Cargo.toml "version = \"$ver\""
want ui/src-tauri/tauri.conf.json "\"version\": \"$ver\""
want ui/dist/index.html ">v$ver<"
want packaging/arch/PKGBUILD "pkgver=$ver"
want packaging/homebrew/subd.rb "tags/v$ver.tar.gz"
want packaging/nix/package.nix "version = \"$ver\";"
want packaging/nix/package.nix "rev = \"v$ver\";"
want packaging/guix/subd.scm "(version \"$ver\")"
want packaging/rpm/subd.spec "Version:        $ver"
want packaging/scoop/subd.json "\"version\": \"$ver\""
want packaging/openwrt/Makefile "PKG_VERSION:=$ver"
want README.md "mlnekit/subd:$ver"
for f in packaging/winget/*.yaml; do
    want "$f" "PackageVersion: $ver"
done
want packaging/winget/MLNekit.subd.installer.yaml "v$ver/subd_${ver}_x64_en-US.msi"

# the lock files carry a workspace member's version on the line after its name
for pair in "Cargo.lock:subd" "ui/src-tauri/Cargo.lock:subd-ui"; do
    file=${pair%:*}
    pkg=${pair#*:}
    got=$(awk -v p="name = \"$pkg\"" '$0 == p { getline; print; exit }' "$file")
    if [ "$got" = "version = \"$ver\"" ]; then
        echo "ok   $file ($pkg)"
    else
        echo "FAIL $file ($pkg): $got"
        fail=1
    fi
done

if grep -Eq "^## \[$ver\] - [0-9]{4}-[0-9]{2}-[0-9]{2}$" CHANGELOG.md; then
    echo "ok   CHANGELOG.md has the $ver section"
else
    echo "FAIL CHANGELOG.md: no '## [$ver] - YYYY-MM-DD' section"
    fail=1
fi

# placeholders that wait for the published artifacts (not an error)
grep -rn --exclude=README.md "TODO" packaging 2>/dev/null | sed 's/^/todo /' || true

if [ "$fail" -ne 0 ]; then
    echo "version check failed" >&2
    exit 1
fi
echo "release version $ver: consistent"

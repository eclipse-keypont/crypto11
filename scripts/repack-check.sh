#!/usr/bin/env bash
# SPDX-FileCopyrightText: 2026 Thales Group and the crypto11 Contributors
# SPDX-FileCopyrightText: 2026 The Eclipse Foundation KeyPont project maintainers
# SPDX-License-Identifier: MIT
#
# repack-check — build and test crypto11 against the pkcs11-go that Debian ships.
#
# crypto11 contains no C: the cgo comes from github.com/eclipse-keypont/pkcs11-go,
# whose vendored PKCS #11 headers are OASIS-copyrighted and not modifiable, so
# they are not in Debian main. Debian repacks them out of that package and
# compiles against NSS's headers instead, which means crypto11 is never built
# against the dependency as it sits in this repository's module graph — it is
# built against a repacked copy. A build tag cannot express that: a reverse
# dependency compiles the dependency's cgo code and cannot pass one.
#
# This script replays the recipe on a scratch copy of the dependency recorded in
# go.mod, points crypto11 at it with a `replace`, and runs vet, build and test.
# It is what `make repack-check` runs and what the Repack check workflow runs in
# a debian:sid container.
#
# The recipe is upstream's (pkcs11-go README, "If your distribution cannot ship
# the OASIS headers") and is expected to change: v1.6.0 is meant to handle the
# NSS and OASIS header sets in one tree. Every step below therefore *checks*
# what it is about to modify and says so when it finds something else, instead
# of assuming. When upstream changes shape, this fails naming the step, which is
# where a human should look — not with a cgo error about a missing pkcs11.h.
#
# Requirements: go, gcc, pkg-config and the NSS headers (Debian: libnss3-dev,
# pkg-config). Tests need no token.

set -euo pipefail

dep=github.com/eclipse-keypont/pkcs11-go
repo=$(cd "$(dirname "$0")/.." && pwd)

# A build must never fetch a toolchain: on Debian that is a network access at
# build time. Also keeps a hermetic local run from silently switching.
export GOTOOLCHAIN=${GOTOOLCHAIN:-local}
export CGO_ENABLED=1

step() { printf '\n== %s ==\n' "$*"; }
note() { printf '   note: %s\n' "$*"; }
die()  { printf '   ERROR: %s\n' "$*" >&2; exit 1; }

step "Resolving $dep from go.mod"
cd "$repo"
version=$(go list -m -f '{{.Version}}' "$dep" 2>/dev/null || true)
[ -n "${version:-}" ] || die "$dep is not a direct requirement of go.mod"
src=$(go list -m -f '{{.Dir}}' "$dep" 2>/dev/null || true)
if [ -z "${src:-}" ]; then
    # A fresh CI runner has an empty module cache, and .Dir is only populated
    # for a module whose source has been downloaded. Fetch it, then ask again.
    note "$dep $version is not in the module cache yet; downloading it"
    go mod download "$dep" || die "go mod download $dep failed; a cold cache needs network"
    src=$(go list -m -f '{{.Dir}}' "$dep" 2>/dev/null || true)
fi
[ -n "${src:-}" ] || die "go list reports no source directory for $dep $version"
printf '   %s %s\n   from %s\n' "$dep" "$version" "$src"

command -v pkg-config >/dev/null 2>&1 || die "pkg-config not found (Debian: pkg-config)"
pkg-config --exists nss || die "NSS headers not found via pkg-config (Debian: libnss3-dev)"

scratch=$(mktemp -d)
# Keep the scratch tree when something fails: the state it died in is the useful
# part, and the path was printed a few lines up.
cleanup() {
    status=$?
    if [ "$status" -eq 0 ]; then rm -rf "$scratch"; else printf '\n   left for inspection: %s\n' "$scratch"; fi
    exit "$status"
}
trap cleanup EXIT
depdir=$scratch/pkcs11-go
appdir=$scratch/crypto11
mkdir -p "$appdir"
printf '   scratch directory: %s\n' "$scratch"

step "Copying the dependency out of the module cache"
cp -a "$src" "$depdir"
chmod -R u+w "$depdir"
cd "$depdir"

step "1/5 Removing the OASIS headers"
# Directory-qualified paths, unlike a flat-layout binding's bare pkcs11.h.
if [ -f internal/headers/pkcs11.h ]; then
    rm -f internal/headers/pkcs11.h \
          internal/headers/pkcs11f.h \
          internal/headers/pkcs11t.h \
          internal/headers/REUSE.toml \
          LICENSES/LicenseRef-OASIS-IPR-Policy.txt
else
    note "no vendored OASIS headers present; nothing to remove"
fi

step "2/5 Making system-header mode unconditional"
if [ -f cryptoki/headers_system.go ] && grep -qx '//go:build pkcs11_system_headers' cryptoki/headers_system.go; then
    grep -vx '//go:build pkcs11_system_headers' cryptoki/headers_system.go > hs.tmp
    mv hs.tmp cryptoki/headers_system.go
elif [ -f cryptoki/headers_system.go ]; then
    note "cryptoki/headers_system.go carries no pkcs11_system_headers build tag; left as is"
else
    note "no cryptoki/headers_system.go; assuming the binding selects its headers another way"
fi

step "3/5 Regenerating the constants from the system header"
if [ -f cryptoki/zconst.go ]; then
    mkdir -p .baseline
    cp cryptoki/zconst.go cryptoki/zerror.go cryptoki/zattr.go .baseline/
    nss_inc=$(pkg-config --variable=includedir nss)
    [ -f "$nss_inc/pkcs11t.h" ] || die "NSS pkcs11t.h not found under $nss_inc"
    rm -f cryptoki/zconst.go cryptoki/zerror.go cryptoki/zattr.go
    ln -s "$nss_inc/pkcs11t.h" internal/headers/pkcs11t.h
    printf '   generating from %s\n' "$nss_inc/pkcs11t.h"
    (cd cryptoki && go generate ./...)
else
    note "no generated cryptoki/z*.go; assuming generation is unchanged or not needed"
fi

step "4/5 Comparing the regenerated files with the committed ones"
# Since pkcs11-go v1.6.0 the generator folds the spellings the two header sets
# disagree on and orders its output deterministically, so the files must be
# byte-identical. If they are not, the repacked dependency exports a different
# set of constants from the one this module is compiled against today — exactly
# the drift a tag-based build check never noticed. Older releases differ here
# (NSS calls the six CKA_TRUST_* attributes CKA_PKCS_TRUST_*), so a version
# below v1.6.0 reports what changed instead of failing an unexplained diff.
if [ -d .baseline ]; then
    for f in zconst zerror zattr; do
        if ! cmp -s "cryptoki/$f.go" ".baseline/$f.go"; then
            printf '   %s differs between the OASIS and NSS header sets\n' "$f.go" >&2
            diff -u ".baseline/$f.go" "cryptoki/$f.go" | head -40 >&2 || true
            die "the repacked dependency does not export the constants this tree builds against"
        fi
    done
    printf '   byte-identical: the exported constants do not depend on the header set\n'
else
    note "nothing was regenerated, so there is nothing to compare"
fi

step "Checking the repacked dependency on its own"
go vet ./...
go build ./...
go test ./...

step "5/5 Building and testing crypto11 against it"
cd "$repo"
# The stale vendor/ directory some working copies carry must not travel: with it
# present the go command would switch to -mod=vendor and ignore the replace.
tar --exclude=./.git --exclude=./vendor -cf - . | tar -xf - -C "$appdir"
cd "$appdir"
go mod edit -replace "$dep=$depdir"
go vet ./...
go build ./...
go test ./...

step "PASSED"
printf 'crypto11 builds and tests against a repacked %s %s.\n' "$dep" "$version"

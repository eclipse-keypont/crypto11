<!--
SPDX-FileCopyrightText: 2026 Thales Group and the crypto11 Contributors
SPDX-FileCopyrightText: 2026 Contributors to the Eclipse KeyPont project
SPDX-License-Identifier: MIT
-->

# Packaging for distributions

crypto11 is a Go library with no C of its own, and it is deliberately boring to package. What is not
boring is its dependency: the cgo in a crypto11 build comes from
[`pkcs11-go`](https://github.com/eclipse-keypont/pkcs11-go), whose vendored PKCS #11 headers are
OASIS-copyrighted and not modifiable, so they are not in Debian `main`.

## The source package

Nothing to exclude. This repository redistributes no OASIS file, so `debian/copyright` needs no
`Files-Excluded` — that belongs to the `pkcs11-go` source package, which carries the headers.

`debian/copyright` follows from the SPDX tags (see [Licensing hygiene](./licensing.md)), and is
roughly:

```
Format: https://www.debian.org/doc/packaging-manuals/copyright-format/1.0/
Upstream-Name: crypto11
Source: https://github.com/eclipse-keypont/crypto11

Files: *
Copyright: 2026 Thales Group and the crypto11 Contributors
           2026 Contributors to the Eclipse KeyPont project
License: MIT

Files: internal/pool/*
Copyright: 2017 Google Inc.
           2026 Thales Group
           2026 Contributors to the Eclipse KeyPont project
License: Apache-2.0
```

A GitHub source archive or the module proxy zip both work here; unlike `pkcs11-go` there is nothing
to strip. Tags are signed, so `debian/watch` may follow either.

## The dependency

Debian builds `pkcs11-go` from a tree with the OASIS headers repacked out, its system-header mode
made unconditional and its constants regenerated from NSS's `pkcs11t.h` — the recipe in that
module's README, replayed by its `make repack-check`. **crypto11 passes no build tag**: a tag cannot
propagate, because a dependent package compiles the dependency's cgo code itself. `go.mod` therefore
requires `pkcs11-go` **v1.6.3 or later**: v1.6.0 is the release where generation became independent
of the header set, v1.6.1 closes a silent-failure mode in that recipe — `platform.h` carried its
include target in a macro named `PKCS11_H`, so a header set whose own include guard is also
`PKCS11_H` would find the guard already defined, skip its entire body, and leave cgo unable to
resolve any `CK_*` type; both sets this module tests against guard with `_PKCS11_H_`, so nothing
failed here, but a packager building against a third set would not have been so lucky. v1.6.2
moves that module's own build toolchain to go1.27.5 for `GO-2026-7038`, which changes nothing a
consumer compiles. v1.6.3 fixes the loader accepting any function list that reports 3.2 or later as
a `CK_FUNCTION_LIST_3_2` — a 3.3 or 4.0 default interface was then used for every call, the 2.x
entry points included, through a layout nothing promises starts with the 3.2 one — and adds
`C_GetInterfaceList` as a last place to find a module's 3.2 interface. It is the floor because it is
what this module is tested against, and because the misread interface is a runtime fault no
packager would see in a build.

Two consequences for the `debian/` files:

- **`Depends: libnss3-dev, pkg-config` on the `-dev` package**, not just `Build-Depends`: every
  package that imports crypto11 also compiles `pkcs11-go`'s cgo code, and needs the system headers
  to do it.
- **`export GOTOOLCHAIN = local` in `debian/rules`.** The `go` directive's floor is Go 1.24 (set by
  `weak` and `crypto/mlkem`), nothing in the module graph carries a `toolchain` directive, and a
  switch would be a network access during the build.

## Verifying it

```sh
make repack-check
```

repacks the `pkcs11-go` from `go.mod`, points crypto11 at it with a `replace`, and runs `vet`,
`build` and `test`. It also compares the regenerated constants with the committed ones, so a
dependency whose generated API depends on which header set produced it fails here rather than at
somebody's build. Needs `gcc`, `pkg-config` and `libnss3-dev`. The
[Repack check](../.github/workflows/repack.yml) workflow runs the same target in a `debian:sid`
container on every pull request, and the release pipeline gates a tag on it. The recipe is
upstream's and is expected to shrink as `pkcs11-go` absorbs more of it; the script checks each step
before applying it and names the one that no longer applies.

## Tests, and what a green run means

`go test ./...` self-skips the HSM suite when no token is configured, so a plain build never needs
one. To exercise it — as an autopkgtest should — install `softhsm2` and point the suite at it:

```sh
PKCS11_MODULE=/usr/lib/softhsm/libsofthsm2.so PKCS11_PIN=1234 go test ./...
```

`TestMain` creates ephemeral tokens in a temporary directory (through `SOFTHSM2_CONF`), so nothing is
written to the build tree and no pre-initialised token is required. ML-KEM and ML-DSA need
[SoftHSMv3](https://github.com/pqctoday-org/pqctoday-hsm), which no distribution ships yet; on
SoftHSMv2 those tests skip through `skipIfMechUnsupported`, so a green run there is real coverage of
the v2 mechanisms and no coverage of the post-quantum ones.


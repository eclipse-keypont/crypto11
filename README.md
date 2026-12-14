<!--
SPDX-FileCopyrightText: 2026 Thales Group and the crypto11 Contributors
SPDX-FileCopyrightText: 2026 Contributors to the Eclipse KeyPont project
SPDX-License-Identifier: MIT
-->

# Crypto11

<!-- Badges: every one is drawn by shields.io with style=flat-square, so they share a height, a
     typeface and a corner radius. GitHub's own actions/workflows/*/badge.svg, pkg.go.dev's badge
     and api.scorecard.dev's badge each render at their own metrics and take no style parameter,
     which is why the shields.io equivalents are used instead. The two rows are deliberate: what
     the project is, then whether it is healthy. The default branch here is master, so the
     workflows that gate pushes and pull requests are pinned with branch=master; fuzz.yml runs on
     a schedule and release.yml on v* tags, so neither takes a branch. Every URL in this file is
     an absolute eclipse-keypont one on purpose, so a fork's README keeps pointing at upstream. -->
[![Licence](https://img.shields.io/github/license/eclipse-keypont/crypto11?style=flat-square&logo=opensourceinitiative&logoColor=white&color=1f6feb)](./LICENSE)
[![Go Reference](https://img.shields.io/badge/pkg.go.dev-reference-007d9c?style=flat-square&logo=go&logoColor=white)](https://pkg.go.dev/github.com/eclipse-keypont/crypto11/v2)
[![Release](https://img.shields.io/github/v/release/eclipse-keypont/crypto11?style=flat-square&logo=github&logoColor=white&color=1f6feb)](https://github.com/eclipse-keypont/crypto11/releases/latest)
[![Changelog](https://img.shields.io/badge/changelog-v1%20%E2%86%92%20v2-1f6feb?style=flat-square&logo=keepachangelog&logoColor=white)](./CHANGELOG.md)

[![Build](https://img.shields.io/github/actions/workflow/status/eclipse-keypont/crypto11/ci.yml?branch=master&style=flat-square&logo=githubactions&logoColor=white&label=build)](https://github.com/eclipse-keypont/crypto11/actions/workflows/ci.yml)
[![Lint](https://img.shields.io/github/actions/workflow/status/eclipse-keypont/crypto11/lint.yml?branch=master&style=flat-square&logo=githubactions&logoColor=white&label=lint)](https://github.com/eclipse-keypont/crypto11/actions/workflows/lint.yml)
[![Vulnerability scan](https://img.shields.io/github/actions/workflow/status/eclipse-keypont/crypto11/govulncheck.yml?branch=master&style=flat-square&logo=githubactions&logoColor=white&label=vulnerability%20scan)](https://github.com/eclipse-keypont/crypto11/actions/workflows/govulncheck.yml)
[![Security scan](https://img.shields.io/github/actions/workflow/status/eclipse-keypont/crypto11/gosec.yml?branch=master&style=flat-square&logo=githubactions&logoColor=white&label=security%20scan)](https://github.com/eclipse-keypont/crypto11/actions/workflows/gosec.yml)
[![CodeQL](https://img.shields.io/github/actions/workflow/status/eclipse-keypont/crypto11/codeql.yml?branch=master&style=flat-square&logo=githubactions&logoColor=white&label=codeql)](https://github.com/eclipse-keypont/crypto11/actions/workflows/codeql.yml)
[![Fuzz](https://img.shields.io/github/actions/workflow/status/eclipse-keypont/crypto11/fuzz.yml?style=flat-square&logo=githubactions&logoColor=white&label=fuzz)](https://github.com/eclipse-keypont/crypto11/actions/workflows/fuzz.yml)
[![Release build](https://img.shields.io/github/actions/workflow/status/eclipse-keypont/crypto11/release.yml?style=flat-square&logo=githubactions&logoColor=white&label=release%20build)](https://github.com/eclipse-keypont/crypto11/actions/workflows/release.yml)
[![OpenSSF Scorecard](https://img.shields.io/ossf-scorecard/github.com/eclipse-keypont/crypto11?style=flat-square&logo=openssf&logoColor=white&label=openssf%20scorecard)](https://scorecard.dev/viewer/?uri=github.com/eclipse-keypont/crypto11)

This is an implementation of the standard Golang crypto interfaces that
uses [PKCS#11 v3.2](https://docs.oasis-open.org/pkcs11/pkcs11-spec/v3.2/os/pkcs11-spec-v3.2-os.html)
as a backend.

Low-level PKCS#11 (Cryptoki) bindings, including the PKCS#11 v3.2 mechanisms needed for
post-quantum algorithms such as ML-KEM and ML-DSA, are provided by
[github.com/eclipse-keypont/pkcs11-go](https://pkg.go.dev/github.com/eclipse-keypont/pkcs11-go).
crypto11 builds the familiar `crypto.Signer` / `crypto.Decrypter` Go interfaces on top of it.

**v2** is a breaking release: the PKCS#11 binding moved to
[pkcs11-go](https://pkg.go.dev/github.com/eclipse-keypont/pkcs11-go), bringing PKCS#11 v3.2 and post-quantum
ML-KEM key support, alongside a full lint/vet cleanup and a security-hardening pass. See
[CHANGELOG.md](./CHANGELOG.md) for a summary of what changed between v1 and v2, or
[Releases](https://github.com/eclipse-keypont/crypto11/releases) for the full commit-level history.

This repository is built with a hardened GitHub Actions pipeline: golangci-lint, govulncheck, CodeQL, secret
scanning, dependency review, and an OpenSSF Scorecard rating gate every push, and tagged releases ship a signed,
SLSA3-attested source archive plus a signed [CycloneDX SBOM](#software-bill-of-materials) rather than just being
pushed — see [Verifying release artifacts](#verifying-release-artifacts) below for what ships and how to check it.

# Part of Eclipse KeyPont

crypto11 is part of [Eclipse KeyPont](https://projects.eclipse.org/projects/technology.keypont), alongside
[gose](https://github.com/eclipse-keypont/gose) and [pkcs11-go](https://github.com/eclipse-keypont/pkcs11-go).
*KeyPont* — "key" plus the French *pont* ("bridge") — reflects the project's goal: bridging Go
applications to cryptographic keys held in HSMs and other PKCS#11-backed hardware.

## How crypto11 fits in

```mermaid
%%{init: {"flowchart": {"nodeSpacing": 16, "rankSpacing": 32, "padding": 8}}}%%
flowchart TB
    APP["your Go application"]
    GOSE(["gose<br/>JOSE · JWT · JWK · JWS · JWKS"])
    C11(["crypto11<br/>crypto.Signer / crypto.Decrypter"])
    P11(["pkcs11-go<br/>cryptoki + p11"])
    DRV["vendor PKCS #11 driver"]
    HSM{{"HSM / TPM · keys"}}

    APP --> GOSE
    APP --> C11
    GOSE --> C11
    C11 --> P11
    P11 <-->|"PKCS #11 C API<br/>up to v3.2"| DRV
    DRV <-->|"USB · network · TPM"| HSM

    classDef main fill:#1f6feb,stroke:#1f6feb,color:#fff,font-weight:bold,font-size:16px
    class C11 main
```

# Supported Algorithms

## Asymmetric keys

| Algorithm | Key generation |     Signing      |    Decryption     | Notes                                    |
|-----------|:--------------:|:----------------:|:-----------------:|------------------------------------------|
| RSA       |       ✓        | PKCS#1 v1.5, PSS | PKCS#1 v1.5, OAEP | Via `crypto.Signer` / `crypto.Decrypter` |
| ECDSA     |       ✓        |        ✓         |         —         | Via `crypto.Signer`                      |
| Ed25519   |       ✓        |   pure Ed25519   |         —         | Via `crypto.Signer`; PKCS#11 v3.0 `CKM_EDDSA` |
| DSA       |       ✓        |        ✓         |         —         | Via `crypto.Signer`                      |

To verify signatures or encrypt messages, retrieve the public key and do it in software.

## Post-quantum keys (PKCS#11 v3.2)

| Algorithm   | Key generation | Encapsulation | Decapsulation | Notes                                  |
|-------------|:--------------:|:-------------:|:-------------:|----------------------------------------|
| ML-KEM 512  |       ✓        |       ✓       |       ✓       | FIPS 203 / PKCS#11 v3.2 (`CKM_ML_KEM`) |
| ML-KEM 768  |       ✓        |       ✓       |       ✓       | FIPS 203 / PKCS#11 v3.2 (`CKM_ML_KEM`) |
| ML-KEM 1024 |       ✓        |       ✓       |       ✓       | FIPS 203 / PKCS#11 v3.2 (`CKM_ML_KEM`) |

ML-KEM uses the `MLKEMEncapsulator` / `MLKEMDecapsulator` interfaces (not `crypto.Signer`).
Requires a PKCS#11 v3.2-capable token such as [SoftHSMv3](https://github.com/pqctoday-org/pqctoday-hsm).

| Algorithm | Key generation |   Signing   | Notes                                                    |
|-----------|:--------------:|:-----------:|----------------------------------------------------------|
| ML-DSA-44 |       ✓        | pure ML-DSA | FIPS 204 / PKCS#11 v3.2 (`CKM_ML_DSA`); Go 1.27 or later |
| ML-DSA-65 |       ✓        | pure ML-DSA | FIPS 204 / PKCS#11 v3.2 (`CKM_ML_DSA`); Go 1.27 or later |
| ML-DSA-87 |       ✓        | pure ML-DSA | FIPS 204 / PKCS#11 v3.2 (`CKM_ML_DSA`); Go 1.27 or later |

ML-DSA keys implement `crypto.Signer`, and their public key is a `*mldsa.PublicKey` from
[crypto/mldsa](https://pkg.go.dev/crypto/mldsa). For this reason, ML-DSA needs **Go 1.27 or
later**. With an older Go version, the ML-DSA functions are not available, and the finders skip
ML-DSA keys on the token.

- `Sign` asks the token for a hedged signature, but a token that does not support hedging can fall
  back to the deterministic variant. To select the variant, type-assert the key to `MLDSASigner`:
  `SignHedge` refuses to fall back, and `SignDeterministic` always gives the same signature for
  the same message.
- The context string of `mldsa.Options` is sent to the token. HashML-DSA and an external mu
  (`crypto.MLDSAMu`) are refused.
- Each signature is verified before it is returned, when the public key is known.
- In FIPS 140-3 mode, ML-DSA needs the Go Cryptographic Module v1.26.0 or later. With v1.0.0,
  `crypto/mldsa` returns errors.

## Symmetric keys

| Algorithm | Key sizes         | Modes    | Notes                                                       |
|-----------|-------------------|----------|-------------------------------------------------------------|
| AES       | 128, 192, 256 bit | CBC, GCM | `cipher.BlockMode`, `BlockModeCloser`, `cipher.AEAD`        |
| DES3      | 192 bit           | CBC      | Token support varies                                        |

## Other

| Feature                  | Notes                                           |
|--------------------------|-------------------------------------------------|
| X.509 certificates       | Import and retrieval                            |
| HMAC                     | Token support varies (not available on SoftHSM) |
| Random number generation | Via `io.Reader`                                 |

Signing is done through the
[crypto.Signer](https://pkg.go.dev/crypto#Signer) interface and
decryption through
[crypto.Decrypter](https://pkg.go.dev/crypto#Decrypter).

See [the package documentation](https://pkg.go.dev/github.com/eclipse-keypont/crypto11/v2) for
details of various limitations, especially regarding symmetric crypto.


# Installation

crypto11 requires Go 1.24 or later — the `go` directive in `go.mod`, which CI builds on every
push. ML-DSA keys need Go 1.27 or later. Install the library by running:

> **Note on Go version policy**
>
> crypto11 is a library. Bumping the `go` directive in `go.mod` raises the **minimum** Go version required by every project that imports it, which can break consumers still on older toolchains.
>
> To avoid this, we keep two versions:
> - `go X.Y.0` in `go.mod` — the **minimum** Go version consumers need (kept conservative).
> - `.go-version` — the **recommended** Go version used by maintainers and by CI for linting, scanning and
>   releases (tracks the latest patch release).
>
> CI builds and tests with both the minimum version and the latest stable Go. `go.mod` has no `toolchain`
> directive, so a build with an older Go version uses that Go version instead of downloading a newer one.
> This lets projects on older Go versions still import crypto11, while maintainers can develop and test with the
> latest Go.
> See [#137](https://github.com/eclipse-keypont/crypto11/issues/137) for context.

```sh
go get github.com/eclipse-keypont/crypto11/v2
```

The crypto11 library needs to be configured with information about your PKCS#11 installation. This is either done
programmatically
(see the `Config` struct in [the package
documentation](https://pkg.go.dev/github.com/eclipse-keypont/crypto11/v2#Config)) or via a
configuration
file. The configuration file is a JSON representation of the `Config` struct.

A minimal configuration file looks like this:

```json
{
  "Path": "/usr/lib/softhsm/libsofthsm2.so",
  "TokenLabel": "token1",
  "Pin": "password"
}
```

- `Path` points to the library from your PKCS#11 vendor.
- `TokenLabel` is the `CKA_LABEL` of the token you wish to use.
- `Pin` is the password for the `CKU_USER` user.
- `UseGCMIVFromHSM` generates the IV for GCM mechanism from the HSM
- `ReadOnlySessions` opens every session without `CKF_RW_SESSION`, for tokens that refuse a
  read/write session (`CKR_TOKEN_WRITE_PROTECTED`). Key generation, key import and object deletion
  then fail with `CKR_SESSION_READ_ONLY`; use it only when the keys are provisioned elsewhere.

A configuration file that contains a `Pin` is a credential: `ConfigureFromFile` refuses one that
is readable by anyone but its owner (`chmod 600`; not checked on Windows). Better still, keep the
PIN out of the file and out of any Go `string` — which cannot be wiped — by configuring
programmatically with `Config.PinFunc`, a callback called once from `Configure` whose returned
bytes are wiped as soon as the token has been logged into:

```go
ctx, err := crypto11.Configure(&crypto11.Config{
	Path:       "/usr/lib/softhsm/libsofthsm2.so",
	TokenLabel: "token1",
	PinFunc:    func() ([]byte, error) { return secretStore.Read("hsm-pin") },
})
```

# Build

This package is using CGo for cryptographic packages.  
Enable CGo before building Crypto11 :

```sh
go env -w CGO_ENABLED=1
go build
```

A `Makefile` wraps the common developer commands:

| Target                       | Description                                                                               |
|------------------------------|-------------------------------------------------------------------------------------------|
| `make precommit`             | Everything CI runs: build, vet, test, lint, govulncheck, gosec, reuse, drift checks        |
| `make precommit-full`        | The above, plus `repack-check` (needs gcc, pkg-config, `libnss3-dev`)                      |
| `make hooks`                 | Installs `.githooks/pre-commit`, so `make precommit` runs before every commit              |
| `make build`                 | `go build ./...`                                                                          |
| `make test`                  | `go test ./...` (see [Testing Guidance](#testing-guidance) below for HSM-backed coverage) |
| `make lint`                  | Runs `golangci-lint` (v2) against `.golangci.yml`, same checks as CI                      |
| `make lint-fix`              | Runs `golangci-lint` with `--fix` for mechanically-fixable findings                       |
| `make notices`               | Regenerates [`NOTICE.md`](./NOTICE.md) via `go-licenses`                                |
| `make reuse`                 | `reuse lint` plus the `LICENSE` → `LICENSES/` drift checks, same checks as CI             |
| `make version`               | Prints the most recent git tag                                                            |
| `make release VERSION=x.y.z` | Creates a signed `vx.y.z` tag and pushes it, triggering the release workflow              |

# Licensing hygiene

Every file declares its copyright holder and its licence under the
[REUSE specification](https://reuse.software) v3.3 — the `SPDX-FileCopyrightText` and
`SPDX-License-Identifier` tags at the top of each file are what tooling reads, not decoration. CI
enforces it with the same check you can run locally:

```sh
uv tool install reuse   # or: pipx install reuse
make reuse              # reuse lint
```

The layout, and why it is split three ways:

| Where | What |
|-------|------|
| `LICENSES/` | The licence texts `reuse` reads: `MIT.txt` for the original code, `Apache-2.0.txt` for the vendored `internal/pool` |
| inline headers | Everything else — Go, C, YAML, Markdown and dotfile alike |
| [`REUSE.toml`](./REUSE.toml) | The three files that have no comment syntax that survives their own tooling: `go.sum`, `crypto11.config.json.template`, `go-licenses.tpl` |

Two invariants are checked by `make reuse` and by the [REUSE workflow](./.github/workflows/reuse.yml):

- `LICENSES/MIT.txt` is a verbatim copy of the root [`LICENSE`](./LICENSE), and
  `LICENSES/Apache-2.0.txt` of [`internal/pool/LICENSE`](./internal/pool/LICENSE). `reuse` reads
  `LICENSES/` only, so an edit to one side and not the other makes the machine-readable answer and
  the licence a human reads disagree.
- [`NOTICE.md`](./NOTICE.md) is **generated**, so its SPDX block lives in the template body
  ([`go-licenses.tpl`](./go-licenses.tpl)); editing only the output loses the block on the next
  `make notices`.

## Who is named, and why some headers carry two holder lines

- `2026 Thales Group and the crypto11 Contributors`
- `2026 Contributors to the Eclipse KeyPont project`

crypto11 has two eras: work Thales Group wrote before contributing the project to the Eclipse
Foundation, and work since. Both are real, and a file carries whichever apply — the 8 Apache-2.0
files under `internal/pool` also name the two upstream holders (`2017 Google Inc.`, `2026 Thales
Group`) because that code is vendored. The Eclipse KeyPont line says *Contributors*: every author of
a file holds copyright in it, whether or not they maintain it, and the holder names the umbrella
rather than this repository, so a distribution packaging the `pkcs11-go` → `crypto11` → `gose`
chain reports one holder instead of one per repository. The `Copyright (c) …` form appears only in
`LICENSE` and `LICENSES/MIT.txt`, where the MIT text needs it; the tags carry the holder alone, as
the [REUSE FAQ](https://reuse.software/faq/#standard-copyright) recommends.

Every file that can carry a holder carries the Eclipse KeyPont one: `.go-version` through its
`.license` sidecar, `go.sum` and `crypto11.config.json.template` through `REUSE.toml`. Both rules are
enforced by [`scripts/check-copyright.sh`](./scripts/check-copyright.sh), which `make reuse` runs: the
set of holders is closed, so a `©`, a re-added `Copyright (c)` prefix, a "maintainers" or "authors"
spelling, or a renamed umbrella fails the build — and so does a file that can carry the KeyPont holder
and does not. `reuse lint` alone sees neither: any holder satisfies it.

This is not bookkeeping for its own sake: a downstream package derives its machine-readable
`debian/copyright` (or RPM `License:` field) from these tags, and a file that arrives without one
becomes a licence question in the archive instead of a red build here.

# Packaging for distributions

crypto11 is a Go library with no C of its own, and it is deliberately boring to package. What is not
boring is its dependency: the cgo in a crypto11 build comes from
[`pkcs11-go`](https://github.com/eclipse-keypont/pkcs11-go), whose vendored PKCS #11 headers are
OASIS-copyrighted and not modifiable, so they are not in Debian `main`.

## The source package

Nothing to exclude. This repository redistributes no OASIS file, so `debian/copyright` needs no
`Files-Excluded` — that belongs to the `pkcs11-go` source package, which carries the headers.

`debian/copyright` follows from the SPDX tags (see [Licensing hygiene](#licensing-hygiene)), and is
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
requires `pkcs11-go` **v1.6.2 or later**: v1.6.0 is the release where generation became independent
of the header set, v1.6.1 closes a silent-failure mode in that recipe — `platform.h` carried its
include target in a macro named `PKCS11_H`, so a header set whose own include guard is also
`PKCS11_H` would find the guard already defined, skip its entire body, and leave cgo unable to
resolve any `CK_*` type; both sets this module tests against guard with `_PKCS11_H_`, so nothing
failed here, but a packager building against a third set would not have been so lucky. v1.6.2 only
moves that module's own build toolchain to go1.27.5 for `GO-2026-7038`, which changes nothing a
consumer compiles — it is the floor because it is what this module is tested against.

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
[Repack check](./.github/workflows/repack.yml) workflow runs the same target in a `debian:sid`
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

# Testing Guidance

## Disabling tests

To disable specific tests, set the environment variable `CRYPTO11_SKIP=<flags>` where `<flags>` is a comma-separated
list of the following options:

* `CERTS` - disables certificate-related tests. Needed for AWS CloudHSM, which doesn't support certificates.
* `OAEP_LABEL` - disables RSA OAEP encryption tests that use source data encoding parameter (also known as a 'label'
  in some crypto libraries). Needed for AWS CloudHSM.
* `DSA` - disables DSA tests. Needed for AWS CloudHSM (and any other tokens not supporting DSA).

## Test configuration

The test suite never reads a tracked file. Configuration is resolved in three layers, each
overriding the one before:

1. **compiled-in defaults** — `TokenLabel: "crypto11-test"`, `Pin: "1234"`, and *no* module path
2. **a git-ignored JSON file** — `crypto11.config.json.local`, then `crypto11.config.json`, or
   whatever `CRYPTO11_CONFIG_FILE` points at
3. **environment variables**

Two families, by design: **`PKCS11_*` says which token to talk to** (each maps onto a `Config`
field), **`CRYPTO11_*` controls how the test harness behaves**.

| Variable | Meaning |
| --- | --- |
| `PKCS11_MODULE` | absolute path to the PKCS#11 `.so`; `~` and `$VARS` are expanded |
| `PKCS11_PIN` | `CKU_USER` PIN |
| `PKCS11_TOKEN_LABEL` | `CKA_LABEL` of the token |
| `PKCS11_TOKEN_SERIAL` | select by serial instead of label |
| `PKCS11_SLOT` | select by slot number instead of label |
| `CRYPTO11_CONFIG_FILE` | override which local file is read |
| `CRYPTO11_PROVISION` | set to `0` to never create ephemeral tokens (see below) |
| `CRYPTO11_SKIP` | per-feature skip flags for tokens that misreport support |

Environment last is deliberate: CI configures a run without writing anything into the working
tree, and your local file never has to be edited to match a runner.

To get started, copy one of the templates — both copies are git-ignored:

```sh
cp .env.template .env                     # environment variables
$EDITOR .env                              # set PKCS11_MODULE
```

or, if you prefer a config file:

```sh
cp crypto11.config.json.template crypto11.config.json.local
$EDITOR crypto11.config.json.local        # set "Path" to your module
```

`.env` is not read automatically — `go test` does not source it. Load it yourself:

```sh
set -a; . ./.env; set +a
go test ./...
```

or point your editor at it (in VS Code, `"go.testEnvFile": "${workspaceFolder}/.env"`).

**Put literal values in `.env`, not shell expressions.** Sourcing it in a shell expands `$HOME`,
but a dotenv loader — VS Code's `go.testEnvFile` among them — reads the file as plain `key=value`
and hands over `$HOME/...` with the `$` still in it. The harness expands `$VARS` and a leading `~`
as a safety net, but a literal path is what works under every loader. `.env` is git-ignored, so
there is nothing to leak by being explicit.

The module path must be **absolute**. A relative path would let the dynamic linker resolve it
against `LD_LIBRARY_PATH` or the working directory, and a PKCS#11 module is arbitrary native code
that runs the moment it is loaded — so a relative path is rejected rather than resolved.

`PKCS11_TOKEN_LABEL`, `PKCS11_TOKEN_SERIAL` and `PKCS11_SLOT` are mutually exclusive —
PKCS#11 accepts exactly one way to select a token, so setting one clears the other two.

With no module configured anywhere, `go test ./...` narrows to the fuzz targets and passes; a
clean clone needs no setup to be green.

### Ephemeral tokens, and when not to create them

When `PKCS11_MODULE` is set, `TestMain` provisions three throwaway tokens in a temp directory and
points the suite at them, so a SoftHSM run is turnkey. Provisioning calls `C_InitToken`.
`SOFTHSM2_CONF` confines SoftHSM to that temp directory, but a module that ignores it — AWS
CloudHSM, nCipher nShield, a TPM — **would be initialised in place**.

So when you point `PKCS11_MODULE` at anything that is not a throwaway SoftHSM, turn provisioning
off and select the token you already have:

```sh
CRYPTO11_PROVISION=0 PKCS11_MODULE=/opt/nfast/toolkits/pkcs11/libcknfast.so \
  PKCS11_TOKEN_LABEL=my-token go test ./...
```

> **Never commit a module path or a PIN.** `crypto11.config.json`, `crypto11.config.json.local`
> and any other `*.local` file are git-ignored. Only `crypto11.config.json.template`, which
> contains placeholders, is tracked.

## Testing with SoftHSMv3 (recommended)

[SoftHSMv3](https://github.com/pqctoday-org/pqctoday-hsm) supports PKCS#11 v3.2 and is required for
ML-KEM and other post-quantum tests. Token provisioning is fully automated:

```sh
PKCS11_MODULE=/path/to/libsofthsmv3.so go test ./...
```

Override the user PIN (default `1234`):

```sh
PKCS11_MODULE=/path/to/libsofthsmv3.so PKCS11_PIN=mypin go test ./...
```

`TestMain` in `setup_test.go` creates three ephemeral tokens (`crypto11-test`, `token1`, `token2`)
via the PKCS#11 API, exports the `PKCS11_*` variables that point at them, runs all tests, then
cleans up. No external tools or manual token setup are required, and **nothing is written into the
working tree** — so an interrupted run cannot leave your module path or PIN in a file git would
offer to commit.

DSA, DES3, PSS, and HMAC are not supported by SoftHSMv3 and those tests are automatically skipped.

## Debugging one test

There is no cross-test interference to work around: `TestMain` provisions ephemeral tokens, so a
single test is selected with plain `go test`:

```sh
go test -run TestBlockMode ./...
```

Under a debugger:

```sh
dlv test --headless --listen=:2345 --api-version=2 --accept-multiclient -- -test.run TestBlockMode
```

## Testing with AWS CloudHSM

A minimal configuration file for CloudHSM will look like this:

```json
{
  "Path": "/opt/cloudhsm/lib/libcloudhsm_pkcs11_standard.so",
  "TokenLabel": "cavium",
  "Pin": "username:password",
  "UseGCMIVFromHSM": true
}
```

To run the test suite you must skip unsupported tests:

```sh
CRYPTO11_SKIP=CERTS,OAEP_LABEL,DSA go test -v
```

Be sure to take note of the supported mechanisms, key types and other idiosyncrasies described at
https://docs.aws.amazon.com/cloudhsm/latest/userguide/pkcs11-library.html. Here's a collection of things we
noticed when testing with the v2.0.4 PKCS#11 library:

- 1024-bit RSA keys don't appear to be supported, despite what `C_GetMechanismInfo` tells you.
- The `CKM_RSA_PKCS_OAEP` mechanism doesn't support source data. I.e. when constructing a `CK_RSA_PKCS_OAEP_PARAMS`,
  one must set `pSourceData` to `NULL` and `ulSourceDataLen` to zero.
- CloudHSM will generate it's own IV for GCM mode. This is described in their documentation, see footnote 4 on
  https://docs.aws.amazon.com/cloudhsm/latest/userguide/pkcs11-mechanisms.html.
- It appears that `CKA_ID` values must be unique, otherwise you get a `CKR_ATTRIBUTE_VALUE_INVALID` error.
- Very rapid session opening can trigger the following error:
  ```text
  C_OpenSession failed with error CKR_ARGUMENTS_BAD : 0x00000007
  HSM error 8c: HSM Error: Already maximum number of sessions are issued
  ```

## Testing with SoftHSM2

[SoftHSMv2](https://github.com/softhsm/SoftHSMv2) covers all classical algorithms but does **not**
support ML-KEM or other PKCS#11 v3.2 mechanisms (those tests will be skipped automatically via
`skipIfMechUnsupported`).

To set up a slot:

```sh
$ cat softhsm2.conf
directories.tokendir = /path/to/crypto11/tokens
objectstore.backend = file
log.level = INFO
$ mkdir tokens
$ export SOFTHSM2_CONF=`pwd`/softhsm2.conf
$ softhsm2-util --init-token --slot 0 --label test
=== SO PIN (4-255 characters) ===
Please enter SO PIN: ********
Please reenter SO PIN: ********
=== User PIN (4-255 characters) ===
Please enter user PIN: ********
Please reenter user PIN: ********
The token has been initialized.
```

The configuration goes in `crypto11.config.json.local` (git-ignored — see
[Test configuration](#test-configuration)):

```json
{
  "Path": "/usr/lib/softhsm/libsofthsm2.so",
  "TokenLabel": "test",
  "Pin": "password"
}
```

or, equivalently, with no file at all:

```sh
PKCS11_MODULE=/usr/lib/softhsm/libsofthsm2.so PKCS11_TOKEN_LABEL=test CRYPTO11_PROVISION=0 go test ./...
```

OAEP is only partial and HMAC is unsupported on SoftHSMv2, so expect test skips.

## Testing with nCipher nShield

In all cases, it's worth enabling nShield PKCS#11 log output:

```sh
export CKNFAST_DEBUG=2
```

To protect keys with a 1/N operator cardset:

```json
{
  "Path" : "/opt/nfast/toolkits/pkcs11/libcknfast.so",
  "TokenLabel": "rjk",
  "Pin" : "password"
}
```

You can also identify the token by serial number, which in this case
means the first 16 hex digits of the operator cardset's token hash:

```json
{
  "Path" : "/opt/nfast/toolkits/pkcs11/libcknfast.so",
  "TokenSerial": "1d42780caa22efd5",
  "Pin" : "password"
}
```

A card from the cardset must be in the slot when you run `go test`.

To protect keys with the module only, use the 'accelerator' token:

```json
{
  "Path" : "/opt/nfast/toolkits/pkcs11/libcknfast.so",
  "TokenLabel": "accelerator",
  "Pin" : "password"
}
```

(At time of writing) GCM is not implemented, so expect test skips.

## Testing with a TPM and PKCS11

You must know that tpm2-pkcs11 is much more limited than other libraries like softhsm2 for cryptographic operations.  
The absence of the `C_GenerateKey` function in the tpm2-pkcs11 library is one example of the limitations.  
However, some of the tests have been modified to support the tpm2-pkcs11 library's specificities.

To test with a TPM, you need to :

- install a virtual TPM or use a TPM on your machine
- install the `libtpm2_pkcs11` library
- create all the keys you need for the unit tests in the TPM (since C_Generate key is not supported)

Configure :

```json
{
  "Path": "/usr/lib/x86_64-linux-gnu/libtpm2_pkcs11.so.1",
  "TokenLabel": "mylabel",
  "Pin": "mypin"
}
```

Fine tune the unit tests to use the keys you created in the previous step.  
Beware that a lot of unit tests may fail otherwise. You must fine-tune your usecase for a TPM usage.

# Limitations

* The [PKCS1v15DecryptOptions SessionKeyLen](https://pkg.go.dev/crypto/rsa#PKCS1v15DecryptOptions) field
  is not implemented and an error is returned if it is nonzero.
  The reason for this is that it is not possible for crypto11 to guarantee the constant-time behavior in the
  specification.
  See [issue #5](https://github.com/eclipse-keypont/crypto11/issues/5) for further discussion.
* `SecretKey` is not a [cipher.Block](https://pkg.go.dev/crypto/cipher#Block): each block
  would cost a round trip to the token. CBC runs on the token through
  [cipher.BlockMode](https://pkg.go.dev/crypto/cipher#BlockMode) instead (`NewCBCEncrypter`,
  `NewCBCDecrypter`). Prefer the `BlockModeCloser` variants (`NewCBCEncrypterCloser`,
  `NewCBCDecrypterCloser`) and call `Close()`, which `cipher.BlockMode` does not have: the plain
  variants hold a session until the garbage collector finalizes them or the `Context` is closed,
  whichever comes first.
  See [issue #6](https://github.com/eclipse-keypont/crypto11/issues/6) for further discussion.

# Verifying release artifacts

Each GitHub Release ships a deterministic source archive plus everything needed to verify it without trusting
GitHub. For a release `vX.Y.Z` you'll find:

| Asset | Purpose |
|-------|---------|
| `crypto11-vX.Y.Z.tar.gz` | The source archive, built with `git archive` from the tagged commit |
| `crypto11-vX.Y.Z.tar.gz.sha256` | SHA-256 checksum of the archive |
| `crypto11-vX.Y.Z.tar.gz.cosign.bundle` | Keyless [cosign](https://github.com/sigstore/cosign) signature (signed via GitHub Actions OIDC — no private key involved) |
| `crypto11-vX.Y.Z.cdx.json` | [CycloneDX](https://cyclonedx.org/) 1.6 SBOM of the module — see [Software Bill of Materials](#software-bill-of-materials) |
| `crypto11-vX.Y.Z.cdx.json.sha256` | SHA-256 checksum of the SBOM |
| `crypto11-vX.Y.Z.cdx.json.cosign.bundle` | Keyless cosign signature of the SBOM |
| `crypto11-vX.Y.Z.intoto.jsonl` | [SLSA3](https://slsa.dev/) build provenance covering **both** the archive and the SBOM, produced by [slsa-github-generator](https://github.com/slsa-framework/slsa-github-generator) |

Download all assets for the release you want to verify:

```sh
gh release download vX.Y.Z --repo eclipse-keypont/crypto11
```

**1. Verify the checksums**

```sh
sha256sum -c crypto11-vX.Y.Z.tar.gz.sha256
sha256sum -c crypto11-vX.Y.Z.cdx.json.sha256
```

**2. Verify the cosign signatures** (requires [cosign](https://docs.sigstore.dev/cosign/system_config/installation/))

```sh
for f in crypto11-vX.Y.Z.tar.gz crypto11-vX.Y.Z.cdx.json; do
  cosign verify-blob \
    --bundle "$f.cosign.bundle" \
    --certificate-identity-regexp '^https://github\.com/eclipse-keypont/crypto11/\.github/workflows/release\.yml@refs/tags/v.*$' \
    --certificate-oidc-issuer 'https://token.actions.githubusercontent.com' \
    "$f"
done
```

**3. Verify the SLSA provenance** (requires [slsa-verifier](https://github.com/slsa-framework/slsa-verifier))

The provenance has two subjects — the archive and the SBOM — so verify both in one call:

```sh
slsa-verifier verify-artifact \
  --provenance-path crypto11-vX.Y.Z.intoto.jsonl \
  --source-uri github.com/eclipse-keypont/crypto11 \
  --source-tag vX.Y.Z \
  crypto11-vX.Y.Z.tar.gz crypto11-vX.Y.Z.cdx.json
```

**4. Verify the git tag itself** — release tags are GPG/SSH-signed by `make release` (`git tag -s`):

```sh
git verify-tag vX.Y.Z
```

`go get` consumers don't need any of this — they fetch source through the Go module proxy and verify it via
`go.sum` / `sum.golang.org`. These assets exist for auditors and to satisfy OpenSSF Scorecard's Signed-Releases
check.

# Software Bill of Materials

Every release ships a [CycloneDX](https://cyclonedx.org/) 1.6 SBOM (`crypto11-vX.Y.Z.cdx.json`), generated with
[`cyclonedx-gomod`](https://github.com/CycloneDX/cyclonedx-gomod) and signed and attested exactly like the source
archive (see [Verifying release artifacts](#verifying-release-artifacts)). It describes:

* the `crypto11` component itself, typed as a **library**, with its module path, version and VCS reference;
* its build-time dependency graph — `pkcs11-go` and `pkg/errors` — as `pkg:golang/...` PackageURLs;
* the **Go standard library** as a component (`pkg:golang/std@goX.Y.Z`), so stdlib CVEs stay visible to SBOM
  consumers, matching what `govulncheck` covers;
* detected **licenses**, recorded as CycloneDX evidence rather than assertions (detection is heuristic), plus
  **declared** licences the scan gets wrong or cannot see:
  * `crypto11` itself is `MIT` and `Apache-2.0` — the scan reaches `internal/pool/LICENSE` first and would
    otherwise label the whole module Apache-2.0;
  * `pkcs11-go` is `MIT` and `LicenseRef-OASIS-IPR-Policy`, because it vendors three OASIS headers that are not
    MIT and are declared in its own `REUSE.toml`, not its `LICENSE` file.

  The two fields can disagree, and that is expected: `evidence` says what `cyclonedx-gomod` detected, and its
  detector reports a **single** licence per component — the highest-confidence match, ties broken alphabetically.
  A tree that is REUSE-compliant necessarily carries more than one licence text under `LICENSES/`, so this
  module reads as `Apache-2.0` there (`Apache-2.0` sorts before `MIT`) while being MIT in fact. `evidence` is
  left as the tool's view rather than rewritten; `licenses` is the field to read.

  Declarations are structured entries, one object per licence, with an SPDX `id` or — where there is no SPDX
  identifier — a `name`. That is the schema's “list of licenses” form of `licenseChoice`; the alternative is a
  single SPDX expression string, which is less useful to a machine reader and cannot be mixed with the list.

Test-only dependencies (`testify` and friends) are deliberately excluded: they are not part of what a consumer of
the library links against, and including them produces false positives in downstream vulnerability scanners.

Regenerate the SBOM yourself with the same command CI runs:

```sh
go install github.com/CycloneDX/cyclonedx-gomod/cmd/cyclonedx-gomod@v1.10.0
make sbom          # writes crypto11.cdx.json
```

`make sbom` is the whole pipeline: `cyclonedx-gomod`, then
[`tools/sbom-licences`](./tools/sbom-licences) to add the declared licence. That second step is why the artifact
is not raw `cyclonedx-gomod` output — the tool reads a module's `LICENSE` and cannot see `LICENSES/` or REUSE
metadata. It rewrites only when the entry is missing, so the output stays byte-reproducible:

The SBOM is generated with `-noserial -notimestamp`, so it is byte-reproducible from the tagged commit — checking
out `vX.Y.Z` and running `make sbom` on linux/amd64 yields the same content as the published artifact (the
`goos`/`goarch` PackageURL qualifiers make the output platform-specific).

Feed it into whatever consumes CycloneDX — for example
[Dependency-Track](https://dependencytrack.org/), [osv-scanner](https://github.com/google/osv-scanner)
(`osv-scanner scan source --sbom crypto11-vX.Y.Z.cdx.json`) or `grype sbom:crypto11-vX.Y.Z.cdx.json`.

# Contributions

Contributions are gratefully received. Before beginning work on sizeable changes, please open an issue first to
discuss.

Here are some topics we'd like to cover:

* Full test instructions for additional PKCS#11 implementations.

# Security

To report a vulnerability, **do not open a public issue** — use
[private vulnerability reporting](https://github.com/eclipse-keypont/crypto11/security/advisories/new) or contact
the Eclipse Foundation security team. See [`SECURITY.md`](./SECURITY.md) for the full policy, supported versions
and scope.

# Third-party notices

[`NOTICE.md`](./NOTICE.md) lists all third-party dependency licenses and is auto-generated via `make notices` (requires [`go-licenses`](https://github.com/google/go-licenses)).

# Vulnerability check

`make govulncheck` runs the reachability-aware scan the
[govulncheck workflow](./.github/workflows/govulncheck.yml) gates every push on. There is no
transcript here on purpose: its package and module counts move with every dependency bump, so a
pasted run would describe an older tree than the one you are reading.

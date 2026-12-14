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
SLSA3-attested source archive plus a signed
[CycloneDX SBOM](./docs/releasing.md#software-bill-of-materials) rather than just being pushed — see
[Verifying a release](./docs/releasing.md#verifying-a-release) for what ships and how to check it.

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

```sh
go get github.com/eclipse-keypont/crypto11/v2
```

> **Go version policy.** `go.mod` carries the **minimum** a consumer needs, kept conservative because
> raising it can break importers; [`.go-version`](./.go-version) is the **recommended** toolchain the
> `Makefile` and CI use for linting, scanning and releases. CI builds both, and `go.mod` has no
> `toolchain` directive, so an older Go builds with itself instead of downloading a newer one. See
> [#137](https://github.com/eclipse-keypont/crypto11/issues/137) for the reasoning.

A `Context` talks to one token. It is created programmatically — the `Config` struct is in
[the package documentation](https://pkg.go.dev/github.com/eclipse-keypont/crypto11/v2#Config) — or
from a JSON file holding that struct:

```json
{
  "Path": "/usr/lib/softhsm/libsofthsm2.so",
  "TokenLabel": "token1",
  "Pin": "password"
}
```

- `Path` points to the library from your PKCS#11 vendor, and must be absolute: a relative path is
  resolved by the dynamic linker and a module runs the moment it is loaded.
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

Key generation, lookup and signing are compiled as examples rather than printed here, so they
cannot drift from the API:

<https://pkg.go.dev/github.com/eclipse-keypont/crypto11/v2#pkg-examples>

# Build

The package is cgo, and the cgo comes from
[pkcs11-go](https://github.com/eclipse-keypont/pkcs11-go): a C toolchain is needed to build it and a
PKCS #11 module to run it. Enable CGo before building:

```sh
go env -w CGO_ENABLED=1
go build
```

`make build` and `make precommit` wrap this. `make precommit` is the whole gate CI runs; the target
list, the toolchain pin and the pre-commit hook are in
[CONTRIBUTING.md](./CONTRIBUTING.md#running-the-checks-locally).

# Documentation

| Document | What it covers |
|----------|----------------|
| [`docs/testing.md`](./docs/testing.md) | The test harness, every `PKCS11_*` and `CRYPTO11_*` variable, and per-token recipes: SoftHSMv3, SoftHSM2, AWS CloudHSM, nCipher nShield, TPM |
| [`docs/packaging.md`](./docs/packaging.md) | `debian/copyright`, the `pkcs11-go` repack for distributions that cannot ship the OASIS headers, and `make repack-check` |
| [`docs/releasing.md`](./docs/releasing.md) | What a release ships, how to verify it, and the CycloneDX SBOM |
| [`docs/licensing.md`](./docs/licensing.md) | REUSE, the licence layout, and why some files carry two copyright holders |
| [`CONTRIBUTING.md`](./CONTRIBUTING.md) | Signed commits, the ECA, the local check gate, fuzzing, commit and review conventions |
| [`SECURITY.md`](./SECURITY.md) | Reporting a vulnerability, the supported line and the scope |
| [`CHANGELOG.md`](./CHANGELOG.md) | What changed, release by release |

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

# Contributions

Contributions are gratefully received. [`CONTRIBUTING.md`](./CONTRIBUTING.md) covers the three
provenance requirements (a signed commit, a `Signed-off-by` trailer, the Eclipse Contributor
Agreement), the local check gate, fuzzing, and the commit and review conventions. Before starting
sizeable work, open an issue first to discuss it.

# Security

To report a vulnerability, **do not open a public issue** — use
[private vulnerability reporting](https://github.com/eclipse-keypont/crypto11/security/advisories/new) or contact
the Eclipse Foundation security team. See [`SECURITY.md`](./SECURITY.md) for the full policy, the
supported line, the scope and the scans that gate a push.

# Third-party notices

[`NOTICE.md`](./NOTICE.md) lists all third-party dependency licenses and is auto-generated via
`make notices` (requires [`go-licenses`](https://github.com/google/go-licenses)).

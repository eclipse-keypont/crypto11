<!--
SPDX-FileCopyrightText: 2026 Thales Group and the crypto11 Contributors
SPDX-FileCopyrightText: 2026 The Eclipse Foundation KeyPont project maintainers
SPDX-License-Identifier: MIT
-->

# Third-Party Notices

This project uses the following third-party Go modules.

| Package | License | License URL |
|---------|---------|-------------|
| `github.com/eclipse-keypont/pkcs11-go` | MIT | [Link](https://github.com/eclipse-keypont/pkcs11-go/blob/v1.6.1/LICENSE) |

## Test-only dependencies

The following modules are used only by the test suite. They are not compiled into the released artifact and are therefore not part of what consumers link against.

| Package | License | License URL |
|---------|---------|-------------|
| `github.com/stretchr/testify` | MIT | [Link](https://github.com/stretchr/testify/blob/v1.12.1/LICENSE) |
| `github.com/stretchr/testify/internal/difflib` | BSD-3-Clause | [Link](https://github.com/stretchr/testify/blob/v1.12.1/internal/difflib/LICENSE) |
| `github.com/stretchr/testify/internal/spew` | ISC | [Link](https://github.com/stretchr/testify/blob/v1.12.1/internal/spew/LICENSE) |
| `go.yaml.in/yaml/v3` | MIT | [Link](https://github.com/yaml/go-yaml/blob/v3.0.5/LICENSE) |

## Vendored source (in-tree)

The following code is copied directly into this repository and is not a Go module dependency, so it is not covered by the table above.

| Path | Origin | License | License file |
|------|--------|---------|--------------|
| `internal/pool` | `github.com/thales-e-security/pool` (extracted from `vitess.io/vitess`) | Apache-2.0 | [internal/pool/LICENSE](internal/pool/LICENSE) |

## Headers, and what this table does not cover

crypto11 contains no C and ships no PKCS #11 headers: everything in this repository is MIT, or Apache-2.0 for `internal/pool`. The cgo in a crypto11 build comes from `github.com/eclipse-keypont/pkcs11-go`, which vendors three PKCS #11 headers that are OASIS-copyrighted and not modifiable. That module records them under the local identifier `LicenseRef-OASIS-IPR-Policy`, so the MIT row above describes its Go code only — the licence a scan of its `LICENSE` file reports.

The full notice, and the digests of those three headers, are in the NOTICE.md of that module:

    https://github.com/eclipse-keypont/pkcs11-go/blob/v1.6.1/NOTICE.md

A distribution that cannot ship them — Debian main, which requires modifiability — builds `pkcs11-go` against the PKCS #11 headers of NSS (Network Security Services) instead. Those are MPL-2.0 and carry the legacy RSA Security notice as well; `make repack-check` exercises that build, and "Packaging for distributions" in README.md explains what changes.

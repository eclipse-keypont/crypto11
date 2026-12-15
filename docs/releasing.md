<!--
SPDX-FileCopyrightText: 2026 Thales Group and the crypto11 Contributors
SPDX-FileCopyrightText: 2026 Contributors to the Eclipse KeyPont project
SPDX-License-Identifier: MIT
-->

# Releasing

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

## Verifying a release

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

## Software bill of materials

Every release ships a [CycloneDX](https://cyclonedx.org/) 1.6 SBOM (`crypto11-vX.Y.Z.cdx.json`), generated with
[`cyclonedx-gomod`](https://github.com/CycloneDX/cyclonedx-gomod) and signed and attested exactly like the source
archive (see [Verifying a release](#verifying-a-release)). It describes:

* the `crypto11` component itself, typed as a **library**, with its module path, version and VCS reference;
* its build-time dependency graph — `pkcs11-go` — as a `pkg:golang/...` PackageURL;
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
[`tools/sbom-licences`](../tools/sbom-licences) to add the declared licence. That second step is why the artifact
is not raw `cyclonedx-gomod` output — the tool reads a module's `LICENSE` and cannot see `LICENSES/` or REUSE
metadata. It rewrites only when the entry is missing, so the output stays byte-reproducible: the SBOM is generated
with `-noserial -notimestamp`, so checking out `vX.Y.Z` and running `make sbom` on linux/amd64 yields the same
content as the published artifact (the `goos`/`goarch` PackageURL qualifiers make the output platform-specific).

Feed it into whatever consumes CycloneDX — for example
[Dependency-Track](https://dependencytrack.org/), [osv-scanner](https://github.com/google/osv-scanner)
(`osv-scanner scan source --sbom crypto11-vX.Y.Z.cdx.json`) or `grype sbom:crypto11-vX.Y.Z.cdx.json`.


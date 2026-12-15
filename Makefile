# SPDX-FileCopyrightText: 2026 Thales Group and the crypto11 Contributors
# SPDX-FileCopyrightText: 2026 Contributors to the Eclipse KeyPont project
# SPDX-License-Identifier: MIT

.PHONY: precommit precommit-full hooks check-tidy check-notices \
        build vet test fuzz lint lint-fix govulncheck gosec reuse repack-check \
        notices sbom version release

# ── Tool preconditions ───────────────────────────────────────────────────────
# $(call require,<binary>,<how to install it>) — fail early with an install hint.
#
# Probes by running the tool, not `command -v`: a goenv shim stays on PATH even
# when the tool is not installed for the active Go version, so `command -v` says
# yes and the build dies later. Exit 127 (missing binary or dead shim) is the
# only status treated as missing; tools without --version exit 1 or 2 and pass.
#
# A hint must not contain a comma — make would read it as another $(call) argument.
define require
@$(1) --version >/dev/null 2>&1; \
if [ $$? -eq 127 ]; then \
    echo "$(1) not found. Install it with:"; \
    echo "  $(2)"; \
    exit 1; \
fi
endef

# ── Toolchain ────────────────────────────────────────────────────────────────
# `.go-version` is the one place the build toolchain is pinned — CI's setup-go
# reads it too. Exported so every recipe below uses it and not whatever `go`
# happens to be on PATH: govulncheck's standard-library findings are derived from
# the toolchain in use, so a gate run under a different Go can pass on the same
# commit that CI fails. An explicit GOTOOLCHAIN in the environment wins, which is
# what CI sets (it has already installed the pin).
GO_VERSION := $(strip $(shell cat .go-version 2>/dev/null))
ifneq ($(GO_VERSION),)
GOTOOLCHAIN ?= go$(GO_VERSION)
export GOTOOLCHAIN
endif

# ── Local gate ───────────────────────────────────────────────────────────────
# One target that runs every check CI runs, so "green locally" means "green in
# CI" without having to know which workflow is which. Run it before you commit,
# and not after — every check below has caught a real failure that CI then found
# again, and the vulnerability database moves independently of this code, so a
# tree that passed last week can fail today with no edit at all.
#
#   make precommit        # the everyday gate
#   make precommit-full   # adds repack-check: needs gcc, pkg-config and the NSS
#                         # headers (libnss3-dev), and rebuilds pkcs11-go from a
#                         # repack, so it is the slow one
#
#   make hooks            # install the pre-commit hook that runs `precommit`
#
# Deliberately not included: `make fuzz` (unbounded by design — the seed corpora
# already run inside `make test`), `make sbom` (a release artefact, not a
# committed file) and the cross-architecture builds (CI's matrix, and they need no
# crypto11 edit to stay green).
#
# Order matters only in that it fails fastest first; make runs prerequisites in
# the order written and stops at the first failure.
GATE := build vet test lint govulncheck gosec reuse check-tidy check-notices

precommit: $(GATE)
precommit-full: $(GATE) repack-check

# ── Generated-file drift ─────────────────────────────────────────────────────
# Generated files rot silently: a dependency bump moves a version and NOTICE.md
# still points at the old tag, or somebody hand-edits the output and the next
# regeneration deletes the edit. `check-tidy` regenerates go.mod/go.sum into a
# scratch copy and compares, so a failing check never leaves a modified file in
# the working tree; `check-notices` is tool-free by necessity (see
# scripts/check-notices.sh for why go-licenses cannot be the check).

check-tidy:
	@tmp=$$(mktemp -d); cp go.mod go.sum $$tmp/; \
	if ! go mod tidy; then cp $$tmp/go.mod go.mod; cp $$tmp/go.sum go.sum; rm -rf $$tmp; exit 1; fi; \
	if cmp -s go.mod $$tmp/go.mod && cmp -s go.sum $$tmp/go.sum; then \
	    rm -rf $$tmp; echo "go.mod/go.sum are tidy"; \
	else \
	    diff -u $$tmp/go.mod go.mod | head -40; \
	    echo "go mod tidy would change go.mod/go.sum: run 'go mod tidy' and commit the result."; \
	    cp $$tmp/go.mod go.mod; cp $$tmp/go.sum go.sum; rm -rf $$tmp; exit 1; \
	fi

check-notices:
	./scripts/check-notices.sh

# ── Hooks ────────────────────────────────────────────────────────────────────
# core.hooksPath rather than a copy in .git/hooks: the hook is then the committed
# file every checkout shares, and editing it needs no reinstall. The hook skips
# itself while git is rewriting history (rebase, cherry-pick, revert, merge),
# because those commits were already checked when they were written.
hooks:
	@git config core.hooksPath .githooks
	@echo "core.hooksPath = .githooks — pre-commit now runs 'make precommit'"

# ── Build ────────────────────────────────────────────────────────────────────
build:
	go build ./...

# ── Vet ──────────────────────────────────────────────────────────────────────
vet:
	go vet ./...

# ── Tests ────────────────────────────────────────────────────────────────────
# Plain `go test ./...` works standalone: TestMain (setup_test.go) skips the
# HSM-backed suite cleanly when no PKCS#11 module can be resolved from the
# environment or a git-ignored local config file.
#
# For full coverage (including ML-KEM / PKCS#11 v3.2 tests) against SoftHSMv3:
#   PKCS11_MODULE=/usr/local/lib/softhsm/libsofthsm3.so go test ./...
test:
	go test ./...

# ── Fuzzing ──────────────────────────────────────────────────────────────────
# Runs each fuzz target in fuzz_test.go in turn, for FUZZTIME each. No PKCS#11
# module is needed: the targets parse bytes off the token and TestMain narrows
# the run to them when no token is configured.
#
#   make fuzz                          # every target, 30s each
#   make fuzz FUZZTIME=5m              # longer budget
#   make fuzz FUZZ=FuzzKMACEncodings   # one target
#
# The seed corpora already run as part of `make test`; this is the open-ended
# search on top of them. A failing input lands in testdata/fuzz/<Target>/ —
# commit it, and `make test` replays it from then on.
FUZZTIME ?= 30s
FUZZ ?=
# Target names are read out of the file rather than listed here, so a new target
# is picked up by adding it. The awk/sed pair avoids parentheses, which make
# would try to balance inside $(shell ...).
FUZZ_TARGETS := $(if $(FUZZ),$(FUZZ),$(shell awk '/^func Fuzz/ {print $$2}' fuzz_test.go | sed 's/[^A-Za-z0-9_].*//'))

fuzz:
	@for target in $(FUZZ_TARGETS); do \
	    echo "── $$target ($(FUZZTIME)) ──"; \
	    go test -run '^$$' -fuzz "^$$target$$" -fuzztime $(FUZZTIME) . || exit 1; \
	done

# ── Lint ─────────────────────────────────────────────────────────────────────
# Runs golangci-lint (v2) against .golangci.yml — the same checks as the CI
# Lint workflow, so you can catch issues before pushing.
#
# Install the linter (v2, matching CI's `version: latest`):
#   go install github.com/golangci/golangci-lint/v2/cmd/golangci-lint@latest
# Ensure $(go env GOPATH)/bin is on your PATH, then `golangci-lint version`.
GOLANGCI_LINT ?= golangci-lint
GOLANGCI_LINT_INSTALL_HINT := go install github.com/golangci/golangci-lint/v2/cmd/golangci-lint@latest

lint:
	$(call require,$(GOLANGCI_LINT),$(GOLANGCI_LINT_INSTALL_HINT))
	$(GOLANGCI_LINT) run ./...

# Auto-fix the mechanically-fixable findings (formatting, some conversions):
lint-fix:
	$(call require,$(GOLANGCI_LINT),$(GOLANGCI_LINT_INSTALL_HINT))
	$(GOLANGCI_LINT) run --fix ./...

# ── Vulnerability scan ───────────────────────────────────────────────────────
# Runs govulncheck (reachability-aware, cross-checked against the Go vuln DB) —
# the same check as the CI govulncheck workflow (.github/workflows/govulncheck.yml).
#
# Install govulncheck:
#   go install golang.org/x/vuln/cmd/govulncheck@latest
GOVULNCHECK ?= govulncheck

govulncheck:
	$(call require,$(GOVULNCHECK),go install golang.org/x/vuln/cmd/govulncheck@latest)
	$(GOVULNCHECK) -show verbose ./...

# ── Security scan ────────────────────────────────────────────────────────────
# Runs gosec (Go security checker) — the same check as the CI gosec workflow
# (.github/workflows/gosec.yml). gosec statically inspects the source for
# common security issues (hardcoded credentials, weak crypto, unsafe pointer
# arithmetic, ...).
#
# G115 (integer overflow on conversion) stays enabled. The PKCS#11 C-style
# API (CK_ULONG <-> int) makes it noisy, but each intentional conversion is
# marked individually with `//#nosec G115 -- <reason>` so the rule remains
# active for any new, unannotated conversion.
#
# Install gosec (same version as CI):
#   go install github.com/securego/gosec/v2/cmd/gosec@71577268350e1e0f2f1491de1ef53f1227b43c1f
#
# Pinned to gosec master (x/tools v0.52.0) instead of the v2.29.0 release:
# v2.29.0 links x/tools v0.49.0, which cannot decode the go1.27.3 export data
# (version 5 > maximum supported 4) and fails the scan. Move back to a tagged
# release once one ships x/tools >= v0.50.0.
GOSEC ?= gosec

gosec:
	$(call require,$(GOSEC),go install github.com/securego/gosec/v2/cmd/gosec@71577268350e1e0f2f1491de1ef53f1227b43c1f)
	$(GOSEC) ./...

# ── REUSE compliance ─────────────────────────────────────────────────────────
# Every file declares its copyright holder and SPDX licence under the FSFE REUSE
# specification v3.3 (https://reuse.software), and the licence texts live in
# LICENSES/. `reuse lint` fails if a single file does not — the same check as the
# CI REUSE workflow (.github/workflows/reuse.yml), and the machine-readable
# source every downstream debian/copyright is derived from.
#
# The files that cannot carry a comment header — go.sum, the JSON config
# template, the go-licenses template — are declared in REUSE.toml instead: the
# default "closest" precedence means an inline header always beats a table.
#
# LICENSES/MIT.txt and LICENSES/Apache-2.0.txt are verbatim copies of the two
# licence texts a human reads (LICENSE, internal/pool/LICENSE). reuse reads
# LICENSES/ only, so this target fails if either pair drifts apart: copy the
# original over the copy when editing one.
#
# scripts/check-copyright.sh is the other half: `reuse lint` is satisfied by any
# holder, so it cannot see a notice that drifted to "©", or that lost its
# "Copyright (c)" prefix, or that says "maintainers" where the project says
# "Contributors". That script pins the closed set of holders crypto11 uses and
# requires every file that can carry one to carry the Eclipse KeyPont holder.
#
# Install the linter (either way):
#   uv tool install reuse
#   pipx install reuse
REUSE ?= reuse

reuse:
	$(call require,$(REUSE),uv tool install reuse)
	@cmp -s LICENSE LICENSES/MIT.txt || { \
	    echo "LICENSES/MIT.txt has drifted from LICENSE."; \
	    echo "REUSE reads LICENSES/; humans and Debian read LICENSE:"; \
	    echo "  cp LICENSE LICENSES/MIT.txt"; \
	    exit 1; \
	}
	@cmp -s internal/pool/LICENSE LICENSES/Apache-2.0.txt || { \
	    echo "LICENSES/Apache-2.0.txt has drifted from internal/pool/LICENSE:"; \
	    echo "  cp internal/pool/LICENSE LICENSES/Apache-2.0.txt"; \
	    exit 1; \
	}
	./scripts/check-copyright.sh
	$(REUSE) lint

# ── Distribution readiness ───────────────────────────────────────────────────
# Rebuilds crypto11 against the pkcs11-go that a distribution which cannot ship
# the OASIS PKCS #11 headers will build — Debian: headers repacked out,
# system-header mode unconditional, constants regenerated from NSS's pkcs11t.h —
# because crypto11's cgo comes from that module, not from this one. A build tag
# cannot express this: a reverse dependency compiles the dependency's cgo code
# and cannot pass one.
#
# scripts/repack-check.sh carries the recipe, its requirements and the reason it
# inspects each step before modifying anything. The Repack check workflow runs
# this same target in a debian:sid container.
#
# Requirements: gcc, pkg-config and the NSS headers (Debian: libnss3-dev,
# pkg-config). No token.
repack-check:
	./scripts/repack-check.sh

# ── Licenses ─────────────────────────────────────────────────────────────────
# Regenerates NOTICE.md from the module graph, rendering go-licenses.tpl.
#
# NOTICE.md is generated, so its SPDX block lives in the template body: edit
# go-licenses.tpl, never only the output, or the next run drops the block and
# `make reuse` starts failing on a file nobody touched.
#
# Expected on every run: klog "W... contains non-Go code that can't be inspected
# for further dependencies" warnings for pkcs11-go's cgo shim and PKCS#11
# headers. These are warnings on stderr, not errors — go-licenses resolves the
# import graph by parsing Go source and simply cannot follow .c/.h files (which
# have no Go imports to follow anyway). The target still exits 0. They cannot be
# silenced: go-licenses registers klog's --logtostderr/--stderrthreshold flags
# but ignores them, and filtering stderr here would also hide real failures.
#
# Runtime dependencies are listed first. Test-only dependencies — testify and
# its indirect deps, which consumers never compile — are listed in a separate
# "Test-only dependencies" section, computed as the set difference between the
# --include_tests report and the runtime report.
#
# Install go-licenses:
#   go install github.com/google/go-licenses@latest
#
# go-licenses cannot run on go1.27.4 or later: it walks the standard library, and
# `weak` — a package those toolchains gained — carries no module information,
# which it treats as fatal ("Package weak does not have module info"), so the
# target exits 1. Giving it an older GOTOOLCHAIN does not help when that toolchain
# is a module in the cache. Until it is replaced by an in-repo generator, run this
# target with a goenv-installed toolchain that it still tolerates and
# GOTOOLCHAIN=local, then let scripts/check-notices.sh — which needs no tool — keep
# the file honest in CI and in `make precommit`.
GO_LICENSES ?= go-licenses
NOTICE_FILE ?= NOTICE.md

notices:
	$(call require,$(GO_LICENSES),go install github.com/google/go-licenses@latest)
	@{ pkcs11go=$$(go list -m -f '{{.Version}}' github.com/eclipse-keypont/pkcs11-go); \
	   $(GO_LICENSES) report ./... --ignore github.com/eclipse-keypont/crypto11 --template go-licenses.tpl > $(NOTICE_FILE).tmp && \
	   $(GO_LICENSES) report ./... --include_tests --ignore github.com/eclipse-keypont/crypto11 --template go-licenses.tpl > $(NOTICE_FILE).all.tmp && \
	   ( grep -vxF -f $(NOTICE_FILE).tmp $(NOTICE_FILE).all.tmp || true ) > $(NOTICE_FILE).test.tmp && \
	   cat $(NOTICE_FILE).tmp > $(NOTICE_FILE).new && \
	   { [ ! -s $(NOTICE_FILE).test.tmp ] || { printf '\n## Test-only dependencies\n\nThe following modules are used only by the test suite. They are not compiled into the released artifact and are therefore not part of what consumers link against.\n\n| Package | License | License URL |\n|---------|---------|-------------|\n' >> $(NOTICE_FILE).new && cat $(NOTICE_FILE).test.tmp >> $(NOTICE_FILE).new; }; } && \
	   printf '\n## Vendored source (in-tree)\n\nThe following code is copied directly into this repository and is not a Go module dependency, so it is not covered by the table above.\n\n| Path | Origin | License | License file |\n|------|--------|---------|--------------|\n| `internal/pool` | `github.com/thales-e-security/pool` (extracted from `vitess.io/vitess`) | Apache-2.0 | [internal/pool/LICENSE](internal/pool/LICENSE) |\n' >> $(NOTICE_FILE).new && \
	   printf '\n## Headers, and what this table does not cover\n\ncrypto11 contains no C and ships no PKCS #11 headers: everything in this repository is MIT, or Apache-2.0 for `internal/pool`. The cgo in a crypto11 build comes from `github.com/eclipse-keypont/pkcs11-go`, which vendors three PKCS #11 headers that are OASIS-copyrighted and not modifiable. That module records them under the local identifier `LicenseRef-OASIS-IPR-Policy`, so the MIT row above describes its Go code only — the licence a scan of its `LICENSE` file reports.\n\nThe full notice, and the digests of those three headers, are in the NOTICE.md of that module:\n\n    https://github.com/eclipse-keypont/pkcs11-go/blob/%s/NOTICE.md\n\nA distribution that cannot ship them — Debian main, which requires modifiability — builds `pkcs11-go` against the PKCS #11 headers of NSS (Network Security Services) instead. Those are MPL-2.0 and carry the legacy RSA Security notice as well; `make repack-check` exercises that build, and "Packaging for distributions" in README.md explains what changes.\n' "$$pkcs11go" >> $(NOTICE_FILE).new && \
	   mv $(NOTICE_FILE).new $(NOTICE_FILE); } || { rm -f $(NOTICE_FILE).tmp $(NOTICE_FILE).all.tmp $(NOTICE_FILE).test.tmp $(NOTICE_FILE).new; exit 1; }
	@rm -f $(NOTICE_FILE).tmp $(NOTICE_FILE).all.tmp $(NOTICE_FILE).test.tmp
	@echo "$(NOTICE_FILE) generated"

# ── SBOM ─────────────────────────────────────────────────────────────────────
# Generates a CycloneDX 1.6 SBOM and records the one licence a scanner cannot
# see in it. The release workflow runs this same target, so an auditor can
# regenerate the published crypto11-vX.Y.Z.cdx.json from the tagged source and
# compare hashes.
#
# -std includes the Go standard library as a component (stdlib CVEs stay visible
# to SBOM consumers); -licenses records detected licenses as evidence; test-only
# dependencies are excluded — they are not part of what consumers link against.
# -noserial -notimestamp drop the two nondeterministic fields, making the output
# byte-reproducible for a given tag on a given GOOS/GOARCH (purls carry
# goos/goarch qualifiers, so regenerate on linux/amd64 to match the release).
#
# tools/sbom-licences then adds a *declared* licences list to both components,
# because the scan's findings are wrong in two ways: it reads pkcs11-go's LICENSE
# and reports MIT, missing the three OASIS headers that module vendors under
# LicenseRef-OASIS-IPR-Policy, and it reaches internal/pool/LICENSE and reports
# crypto11 itself as Apache-2.0 when the module is MIT. The declarations come
# from the same metadata NOTICE.md describes, are structured entries (an SPDX id,
# or a name where there is none) rather than one expression string, and validate
# against CycloneDX's bom-1.6.schema.json. Deterministic — it rewrites only when
# something is missing — so the reproducibility above still holds.
#
# Install cyclonedx-gomod (same version as CI):
#   go install github.com/CycloneDX/cyclonedx-gomod/cmd/cyclonedx-gomod@v1.10.0
CYCLONEDX_GOMOD ?= cyclonedx-gomod
SBOM_FILE       ?= crypto11.cdx.json

sbom:
	$(call require,$(CYCLONEDX_GOMOD),go install github.com/CycloneDX/cyclonedx-gomod/cmd/cyclonedx-gomod@v1.10.0)
	$(CYCLONEDX_GOMOD) mod -json -licenses -std -type library \
	    -noserial -notimestamp -output $(SBOM_FILE) .
	go run ./tools/sbom-licences $(SBOM_FILE)
	@echo "$(SBOM_FILE) generated"

# ── Release ───────────────────────────────────────────────────────────────────
# Versioning is git-tag only — there is no in-repo version file/const to bump
# (unlike pkcs11-go, which derives its tag from cryptoki/version.go).
#
#   * Run: make release VERSION=1.7.0   (tags v1.7.0, signed, and pushes)
#   * Or:  make version                  (prints the most recent tag)
#
# The tag is created with `git tag -s` (GPG/SSH-signed, per your git signing
# config) so consumers can `git verify-tag v$VERSION`. Pushing the tag triggers
# .github/workflows/release.yml, which gates on Lint + govulncheck, then builds
# a signed source archive and a signed CycloneDX SBOM, both covered by SLSA3
# provenance. `go get` consumers still rely on go.sum + sum.golang.org, not on
# these release assets.
version:
	@git describe --tags --abbrev=0 2>/dev/null || echo "no tags yet"

release:
	@if [ -z "$(VERSION)" ]; then \
	    echo ""; \
	    echo "Error: VERSION is not set."; \
	    echo ""; \
	    echo "Example:"; \
	    echo "  make release VERSION=1.7.0"; \
	    echo ""; \
	    exit 1; \
	fi
	git tag -s "v$(VERSION)" -m "Release v$(VERSION)"
	git push --tags
	@echo "Released v$(VERSION)"

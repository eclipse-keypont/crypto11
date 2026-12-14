<!--
SPDX-FileCopyrightText: 2026 Thales Group and the crypto11 Contributors
SPDX-FileCopyrightText: 2026 Contributors to the Eclipse KeyPont project
SPDX-License-Identifier: MIT
-->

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
| [`REUSE.toml`](../REUSE.toml) | The three files that have no comment syntax that survives their own tooling: `go.sum`, `crypto11.config.json.template`, `go-licenses.tpl` |

Two invariants are checked by `make reuse` and by the [REUSE workflow](../.github/workflows/reuse.yml):

- `LICENSES/MIT.txt` is a verbatim copy of the root [`LICENSE`](../LICENSE), and
  `LICENSES/Apache-2.0.txt` of [`internal/pool/LICENSE`](../internal/pool/LICENSE). `reuse` reads
  `LICENSES/` only, so an edit to one side and not the other makes the machine-readable answer and
  the licence a human reads disagree.
- [`NOTICE.md`](../NOTICE.md) is **generated**, so its SPDX block lives in the template body
  ([`go-licenses.tpl`](../go-licenses.tpl)); editing only the output loses the block on the next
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
enforced by [`scripts/check-copyright.sh`](../scripts/check-copyright.sh), which `make reuse` runs: the
set of holders is closed, so a `©`, a re-added `Copyright (c)` prefix, a "maintainers" or "authors"
spelling, or a renamed umbrella fails the build — and so does a file that can carry the KeyPont holder
and does not. `reuse lint` alone sees neither: any holder satisfies it.

This is not bookkeeping for its own sake: a downstream package derives its machine-readable
`debian/copyright` (or RPM `License:` field) from these tags, and a file that arrives without one
becomes a licence question in the archive instead of a red build here.


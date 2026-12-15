#!/bin/sh
# SPDX-FileCopyrightText: 2026 Contributors to the Eclipse KeyPont project
# SPDX-License-Identifier: MIT
#
# Fails when a copyright notice drifts, or when a file that can carry one does not
# carry the Eclipse KeyPont holder.
#
# crypto11 has two eras — work Thales Group wrote before contributing the project to
# the Eclipse Foundation, and work since — so the holder set is closed rather than
# singular, and the vendored `internal/pool` adds its own upstream holders. A notice
# that is not one of the forms below is drift even when it names the same people: "©"
# against "(c)", a re-added "Copyright" prefix, "maintainers" or "authors" against
# "Contributors", a renamed umbrella. The exact phrasing is what a downstream summary
# quotes (https://www.eclipse.org/projects/handbook/#ip-copyright-headers), and the tag
# form is the one the REUSE FAQ recommends
# (https://reuse.software/faq/#standard-copyright).
#
# Checked:
#
#   1. every SPDX-FileCopyrightText tag names one of the known holders;
#   2. every tracked file that can carry a notice carries the Eclipse KeyPont one, so
#      new work is tied to the Foundation even where a file also credits Thales Group
#      or the vendored upstream.
#
# Not checked: the prose "Copyright (c) …" form, which `make reuse` already pins to
# `LICENSES/` with `cmp`, and licence texts, which stay verbatim.
#
# Requirements: git. No token, no network.

set -eu

cd "$(dirname "$0")/.."

holder='2026 Contributors to the Eclipse KeyPont project'

# Files that cannot carry the holder inline, and why. Keep this list short and
# justified: a new entry means a file whose own tooling cannot be annotated, and it
# needs either an SPDX tag, a `.license` sidecar, or a REUSE.toml annotation instead.
exempt='.go-version
go.sum
crypto11.config.json.template
LICENSE
LICENSES/Apache-2.0.txt
LICENSES/MIT.txt
internal/pool/LICENSE'

allowed=$(mktemp)
trap 'rm -f "$allowed"' EXIT

cat >"$allowed" <<'EOF'
2017 Google Inc.
2026 Contributors to the Eclipse KeyPont project
2026 Thales Group
2026 Thales Group and the crypto11 Contributors
EOF

status=0

# 1. The closed set of notices. REUSE.toml is the declaration table, not a notice:
# its entries repeat the same holders in TOML syntax.
drifting=$(git grep -n -E '^[[:blank:]]*[#*/;-]*[[:blank:]]*SPDX-FileCopyrightText:' -- . ':!REUSE.toml' 2>/dev/null |
    awk -v list="$allowed" '
        BEGIN { while ((getline line < list) > 0) ok[line] = 1 }
        {
            notice = $0
            sub(/^[^:]+:[0-9]+:/, "", notice)
            sub(/^[[:blank:]]*[#*\/;-]*[[:blank:]]*/, "", notice)
            sub(/^SPDX-FileCopyrightText:[[:blank:]]*/, "", notice)
            if (!(notice in ok)) print $0
        }' || true)

if [ -n "$drifting" ]; then
    echo "copyright notice(s) outside the holders crypto11 uses:"
    printf '%s\n' "$drifting" | sed 's/^/  /'
    echo
    echo "known holders:"
    sed 's/^/  /' "$allowed"
    status=1
fi

# 2. The KeyPont holder, present everywhere a notice fits.
is_exempt() {
    printf '%s\n' "$exempt" | grep -qxF "$1"
}

missing=$(git ls-files | while read -r file; do
    is_exempt "$file" && continue
    grep -qF "$holder" "$file" 2>/dev/null || echo "$file"
done)

if [ -n "$missing" ]; then
    echo "file(s) with no Eclipse KeyPont copyright notice:"
    printf '%s\n' "$missing" | sed 's/^/  /'
    echo
    echo "add the tag, a .license sidecar, or a REUSE.toml annotation — docs/licensing.md,"
    echo "\"Who is named, and why some headers carry two holder lines\"."
    status=1
fi

if [ "$status" -eq 0 ]; then
    echo "copyright notices name the known holders, and every file carries the Eclipse KeyPont one"
fi

exit "$status"

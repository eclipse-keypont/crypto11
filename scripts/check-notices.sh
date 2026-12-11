#!/bin/sh
# SPDX-FileCopyrightText: 2026 Thales Group and the crypto11 Contributors
# SPDX-FileCopyrightText: 2026 The Eclipse Foundation KeyPont project maintainers
# SPDX-License-Identifier: MIT
#
# Fails if NOTICE.md no longer describes this module's dependency graph.
#
# Why this exists instead of regenerating into a scratch file: NOTICE.md is
# produced by `make notices`, which drives google/go-licenses, and go-licenses
# cannot run on go1.27.4 or later — it walks the standard library, and `weak` (a
# package those toolchains gained) carries no module information, which it treats
# as fatal. That is a tool defect, not a change in what crypto11 depends on, so a
# check that needs the tool would be unrunnable on the toolchain this repository
# pins.
#
# What it checks instead needs nothing but the go command, and covers the drifts
# that actually happen:
#
#   1. a module an imported package comes from has no row in NOTICE.md — a new
#      dependency, or one promoted from test-only to runtime;
#   2. a row still points at a version the graph has moved past — the case a
#      `go get -u` produces, and the one that rotted twice before;
#   3. a row survives for a module nothing imports any more.
#
# It cannot check the licence column: that is a judgement about a licence text,
# and `make notices` is where it is made. Rows are keyed by package path (testify
# vendors difflib and spew, each with its own licence), so a row belongs to a
# module when it is that module's path or lies beneath it. A missing row for one
# of those sub-licensed packages is therefore invisible here; what is guaranteed
# is that every module is listed at the right version and nothing stale survives.
#
# Requirements: the go command and a resolved module graph. No token, and no
# network when the module cache is warm.

set -eu

cd "$(dirname "$0")/.."

NOTICE=${NOTICE:-NOTICE.md}

[ -f "$NOTICE" ] || { echo "$NOTICE is missing"; exit 1; }

graph=$(mktemp)
trap 'rm -f "$graph"' EXIT

# Modules that imported packages come from. `go list -deps` reports the module of
# every package it reaches, so a module named in go.mod that nothing imports —
# testify's objx, reached only through testify's own go.mod — is absent from both
# lists and, correctly, from NOTICE.md.
{
    go list -deps -f '{{with .Module}}{{.Path}} {{.Version}}{{end}}' ./...
    go list -deps -test -f '{{with .Module}}{{.Path}} {{.Version}}{{end}}' ./...
} 2>/dev/null | grep -v '^$' | sort -u |
    awk -v self="$(go list -m -f '{{.Path}}')" '$1 != self' >"$graph"

# row_for <module path> — prints the row NOTICE.md would carry for a module, which
# is the module path itself unless the module has no row of its own and only its
# sub-packages do.
has_row() {
    grep -qF "| \`$1\` |" "$NOTICE" && return 0
    grep -qF "| \`$1/" "$NOTICE" && return 0
    return 1
}

in_graph() {
    while read -r path _; do
        case "$1" in
        "$path" | "$path"/*) return 0 ;;
        esac
    done <"$graph"
    return 1
}

status=0

# 1 and 2.
while read -r path version; do
    [ -n "$path" ] || continue
    if ! has_row "$path"; then
        echo "NOTICE.md has no row for $path $version: run 'make notices'"
        status=1
        continue
    fi
    if [ -n "$version" ] && grep -qF "| \`$path\` |" "$NOTICE" &&
        ! grep -F "| \`$path\` |" "$NOTICE" | grep -qF "/blob/$version/"; then
        echo "NOTICE.md points $path at a version other than $version: run 'make notices'"
        status=1
    fi
done <"$graph"

# 3. internal/pool is vendored source with no module, documented in its own table.
if ! sed -n 's/^| `\([^`]*\)` |.*/\1/p' "$NOTICE" | while read -r row; do
    [ "$row" = internal/pool ] && continue
    in_graph "$row" || { echo "NOTICE.md still lists $row, which nothing imports: run 'make notices'"; exit 1; }
done; then
    status=1
fi

if [ "$status" -eq 0 ]; then
    echo "$NOTICE matches the dependency graph ($(wc -l <"$graph" | tr -d ' ') modules)"
fi
exit "$status"

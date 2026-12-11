// SPDX-FileCopyrightText: 2026 Thales Group and the crypto11 Contributors
// SPDX-FileCopyrightText: 2026 The Eclipse Foundation KeyPont project maintainers
// SPDX-License-Identifier: MIT

// Command sbom-licences records, in a CycloneDX SBOM, the licences a scanner
// cannot see.
//
// cyclonedx-gomod derives a component's licences from a LICENSE file it finds,
// which is the right source for a module licensed the usual way. Two of ours are
// not:
//
//   - crypto11 itself is MIT, but it vendors internal/pool under Apache-2.0. The
//     scan reaches internal/pool/LICENSE and labels the whole module Apache-2.0,
//     so the root component — the one consumers read first — was wrong.
//   - github.com/eclipse-keypont/pkcs11-go is MIT for its Go code and
//     LicenseRef-OASIS-IPR-Policy for the three OASIS PKCS #11 headers it
//     vendors, declared in its REUSE.toml rather than its LICENSE, so a scan
//     reports MIT and stops.
//
// Detection stays where it is, in `evidence`: it is what the tool saw. What this
// adds is a `licenses` declaration, as structured entries rather than one SPDX
// expression. CycloneDX 1.6 allows both — `licenseChoice` is a oneOf of "a list
// of SPDX licenses and/or named licenses" or "a tuple of one SPDX License
// Expression" — and the list is the machine-readable form: one object per
// licence, with `id` from the SPDX enumeration, or `name` when there is no SPDX
// identifier.
//
// Usage: sbom-licences <file.cdx.json>
package main

import (
	"encoding/json"
	"fmt"
	"os"
	"slices"
)

// The two components this command declares licences for. Constants rather than
// flags: this is a release step for this repository, and a silent mismatch would
// be worse than a failure. If either is renamed or removed, the command fails
// loudly instead of quietly writing nothing.
const (
	moduleCrypto11 = "github.com/eclipse-keypont/crypto11/v2"
	modulePKCS11Go = "github.com/eclipse-keypont/pkcs11-go"
)

// license is one entry of a CycloneDX licenses array. Exactly one field is set:
// the schema's `license` definition is a oneOf on `id` and `name`.
type license struct {
	ID   string `json:"id,omitempty"`
	Name string `json:"name,omitempty"`
}

// licenseChoice wraps a single license, which is the shape of an item in the
// "list of licenses" form of `licenseChoice`.
type licenseChoice struct {
	License license `json:"license"`
}

// declaration is a component and the licences it must declare, in order.
type declaration struct {
	// root selects metadata.component instead of an entry in components.
	root     bool
	name     string
	licenses []license
}

var declarations = []declaration{
	{
		root: true,
		name: moduleCrypto11,
		licenses: []license{
			{ID: "MIT"},
			{ID: "Apache-2.0"},
		},
	},
	{
		root: false,
		name: modulePKCS11Go,
		licenses: []license{
			{ID: "MIT"},
			{Name: "LicenseRef-OASIS-IPR-Policy"},
		},
	},
}

func main() {
	if len(os.Args) != 2 {
		fmt.Fprintln(os.Stderr, "usage: sbom-licences <file.cdx.json>")
		os.Exit(2)
	}
	if err := run(os.Args[1]); err != nil {
		fmt.Fprintf(os.Stderr, "sbom-licences: %v\n", err)
		os.Exit(1)
	}
}

func run(path string) error {
	raw, err := os.ReadFile(path) // #nosec G304,G703 -- the path is this command's only argument: a maintainer runs it on a file it just generated
	if err != nil {
		return err
	}

	var bom map[string]any
	if err := json.Unmarshal(raw, &bom); err != nil {
		return fmt.Errorf("%s is not JSON: %w", path, err)
	}

	changed := false
	for _, d := range declarations {
		c, err := find(bom, d)
		if err != nil {
			return err
		}
		changed = declare(c, d) || changed
	}
	if !changed {
		// Nothing to write: a second run over an already-correct file leaves it
		// byte for byte as it was, so a regenerated SBOM compares equal to a
		// published one.
		return nil
	}

	// The encoder is configured rather than json.MarshalIndent so that URLs keep
	// their & and < unescaped, and the output stays readable and diffable.
	f, err := os.Create(path) // #nosec G304,G703 -- the same path the file was read from, in the same release step
	if err != nil {
		return err
	}

	enc := json.NewEncoder(f)
	enc.SetEscapeHTML(false)
	enc.SetIndent("", "  ")
	if err := enc.Encode(bom); err != nil {
		_ = f.Close()
		return err
	}
	// A close error on a regular file means the write may not have landed, which
	// is worth failing the release step for.
	return f.Close()
}

// find returns the component a declaration applies to.
func find(bom map[string]any, d declaration) (map[string]any, error) {
	if d.root {
		metadata, ok := bom["metadata"].(map[string]any)
		if !ok {
			return nil, fmt.Errorf("no metadata object")
		}
		root, ok := metadata["component"].(map[string]any)
		if !ok {
			return nil, fmt.Errorf("no metadata.component object")
		}
		if name, _ := root["name"].(string); name != d.name {
			return nil, fmt.Errorf("metadata.component is %q, not %q; has the module been renamed?", name, d.name)
		}
		return root, nil
	}

	components, ok := bom["components"].([]any)
	if !ok {
		return nil, fmt.Errorf("no components array; the SBOM has no dependency graph")
	}
	for _, entry := range components {
		c, ok := entry.(map[string]any)
		if !ok {
			continue
		}
		if name, _ := c["name"].(string); name == d.name {
			return c, nil
		}
	}
	return nil, fmt.Errorf("%q is not in the SBOM; has the module been renamed?", d.name)
}

// declare writes the declared licences into a component and reports whether the
// document changed.
//
// An array carrying an SPDX expression, or an entry in any other shape, is
// rebuilt rather than extended: the schema makes "a list of licences" and "one
// expression" alternatives (a oneOf), so the forms must not be mixed, and an
// SBOM written by an earlier revision of this command holds the expression form.
func declare(component map[string]any, d declaration) bool {
	var have []licenseChoice
	rebuild := false

	if existing, ok := component["licenses"].([]any); ok {
		for _, entry := range existing {
			obj, ok := entry.(map[string]any)
			if !ok {
				rebuild = true
				continue
			}
			if _, isExpression := obj["expression"]; isExpression {
				rebuild = true
				continue
			}
			inner, ok := obj["license"].(map[string]any)
			if !ok {
				rebuild = true
				continue
			}
			l := license{}
			l.ID, _ = inner["id"].(string)
			l.Name, _ = inner["name"].(string)
			have = append(have, licenseChoice{License: l})
		}
	}

	want := make([]licenseChoice, 0, len(d.licenses))
	for _, l := range d.licenses {
		choice := licenseChoice{License: l}
		want = append(want, choice)
		if !slices.Contains(have, choice) {
			rebuild = true
		}
	}
	if !rebuild {
		return false
	}

	// Declared licences first, in declaration order; then anything the component
	// already carried that we were not told about, so a future licence added by
	// the scan is not silently dropped.
	out := make([]any, 0, len(want)+len(have))
	for _, choice := range want {
		out = append(out, choice)
	}
	for _, choice := range have {
		if !slices.Contains(want, choice) {
			out = append(out, choice)
		}
	}
	component["licenses"] = out
	return true
}

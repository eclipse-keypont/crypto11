// SPDX-FileCopyrightText: 2026 Thales Group and the crypto11 Contributors
// SPDX-FileCopyrightText: 2026 The Eclipse Foundation KeyPont project maintainers
// SPDX-License-Identifier: MIT

package main

import (
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
)

// fixture is the shape cyclonedx-gomod produces: detected licences in evidence,
// no declared licences at all, and the root component mislabelled with the first
// LICENSE file the scan found (internal/pool/LICENSE, Apache-2.0).
const fixture = `{
  "bomFormat": "CycloneDX",
  "specVersion": "1.6",
  "components": [
    {
      "type": "library",
      "name": "github.com/eclipse-keypont/pkcs11-go",
      "version": "v1.6.0",
      "purl": "pkg:golang/github.com/eclipse-keypont/pkcs11-go@v1.6.0?goarch=amd64&goos=linux&type=module",
      "evidence": {
        "licenses": [{"license": {"id": "MIT"}}]
      }
    }
  ],
  "metadata": {
    "component": {
      "type": "library",
      "name": "github.com/eclipse-keypont/crypto11/v2",
      "evidence": {
        "licenses": [{"license": {"id": "Apache-2.0"}}]
      }
    }
  }
}
`

func write(t *testing.T, body string) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "bom.cdx.json")
	if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

func read(t *testing.T, path string) map[string]any {
	t.Helper()
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var bom map[string]any
	if err := json.Unmarshal(raw, &bom); err != nil {
		t.Fatalf("output is not JSON: %v\n%s", err, raw)
	}
	return bom
}

// declared returns the components' declared licences as "id|name" strings, and
// fails if any entry is not a license object — an expression would be the form
// this command exists to avoid.
func declared(t *testing.T, component map[string]any) []string {
	t.Helper()
	raw, ok := component["licenses"].([]any)
	if !ok {
		t.Fatalf("no declared licenses on %v", component["name"])
	}
	out := make([]string, 0, len(raw))
	for _, entry := range raw {
		obj, ok := entry.(map[string]any)
		if !ok {
			t.Fatalf("licenses entry is not an object: %v", entry)
		}
		if expression, ok := obj["expression"]; ok {
			t.Fatalf("licenses entry is an SPDX expression (%v); want structured license objects", expression)
		}
		inner, ok := obj["license"].(map[string]any)
		if !ok {
			t.Fatalf("licenses entry has no license object: %v", obj)
		}
		id, _ := inner["id"].(string)
		name, _ := inner["name"].(string)
		if (id == "") == (name == "") {
			t.Fatalf("license entry must set exactly one of id and name: %v", inner)
		}
		out = append(out, id+"|"+name)
	}
	return out
}

func TestDeclaresBothComponents(t *testing.T) {
	path := write(t, fixture)
	if err := run(path); err != nil {
		t.Fatal(err)
	}
	bom := read(t, path)

	root := bom["metadata"].(map[string]any)["component"].(map[string]any)
	if got, want := declared(t, root), []string{"MIT|", "Apache-2.0|"}; !equal(got, want) {
		t.Errorf("crypto11 licences = %v, want %v", got, want)
	}

	dep := bom["components"].([]any)[0].(map[string]any)
	if got, want := declared(t, dep), []string{"MIT|", "|LicenseRef-OASIS-IPR-Policy"}; !equal(got, want) {
		t.Errorf("pkcs11-go licences = %v, want %v", got, want)
	}

	// Evidence stays what the tool detected: a declaration is added, not
	// substituted for the detection.
	evidence := dep["evidence"].(map[string]any)["licenses"].([]any)
	if id := evidence[0].(map[string]any)["license"].(map[string]any)["id"]; id != "MIT" {
		t.Errorf("evidence changed to %v", id)
	}
}

func TestIdempotent(t *testing.T) {
	path := write(t, fixture)
	if err := run(path); err != nil {
		t.Fatal(err)
	}
	first, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if err := run(path); err != nil {
		t.Fatal(err)
	}
	second, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if string(first) != string(second) {
		t.Errorf("second run changed the file:\n%s\n---\n%s", first, second)
	}
}

// An SBOM written by the first revision of this command carries an SPDX
// expression; the schema does not allow mixing that form with a list, so it is
// replaced.
func TestReplacesAnExistingExpression(t *testing.T) {
	body := `{"components":[{"name":"github.com/eclipse-keypont/pkcs11-go","licenses":[{"expression":"MIT AND LicenseRef-OASIS-IPR-Policy"}]}],"metadata":{"component":{"name":"github.com/eclipse-keypont/crypto11/v2"}}}`
	path := write(t, body)
	if err := run(path); err != nil {
		t.Fatal(err)
	}

	bom := read(t, path)
	dep := bom["components"].([]any)[0].(map[string]any)
	if got, want := declared(t, dep), []string{"MIT|", "|LicenseRef-OASIS-IPR-Policy"}; !equal(got, want) {
		t.Errorf("licences = %v, want %v", got, want)
	}
}

func TestFailsWhenTheDependencyIsAbsent(t *testing.T) {
	body := `{"components":[{"name":"example.com/something-else"}],"metadata":{"component":{"name":"github.com/eclipse-keypont/crypto11/v2"}}}`
	if err := run(write(t, body)); err == nil {
		t.Fatal("run succeeded, want an error when the dependency is missing")
	}
}

func TestFailsWhenTheRootIsRenamed(t *testing.T) {
	body := `{"components":[{"name":"github.com/eclipse-keypont/pkcs11-go"}],"metadata":{"component":{"name":"example.com/renamed"}}}`
	if err := run(write(t, body)); err == nil {
		t.Fatal("run succeeded, want an error when the root component is renamed")
	}
}

func equal(a, b []string) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}

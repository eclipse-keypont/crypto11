<!--
SPDX-FileCopyrightText: 2026 Thales Group and the crypto11 Contributors
SPDX-FileCopyrightText: 2026 The Eclipse Foundation KeyPont project maintainers
SPDX-License-Identifier: MIT
-->

# Third-Party Notices

This project uses the following third-party Go modules.

| Package | License | License URL |
|---------|---------|-------------|
{{- range .}}
| `{{.Name}}` | {{.LicenseName}} | {{if and .LicenseURL (ne .LicenseURL "Unknown")}}[Link]({{.LicenseURL}}){{else}}N/A{{end}} |
{{- end}}

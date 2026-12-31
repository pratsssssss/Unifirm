# Vendored JSON schemas (provenance & licensing)

These schema files are vendored verbatim so CSAF validation runs fully offline. They are **not** our work; do not edit the numbers or rules.
Re-fetch from the sources below to update.

| File | Source URL | Publisher | License |
|---|---|---|---|
| `csaf_json_schema.json` | https://docs.oasis-open.org/csaf/csaf/v2.0/csaf_json_schema.json (repo: github.com/oasis-tcs/csaf, `csaf_2.0/json_schema/`) | OASIS CSAF TC | OASIS IPR Policy — redistributable with this notice and copyright retained |
| `cvss-v2.0.json` | https://www.first.org/cvss/cvss-v2.0.json | FIRST.ORG, Inc. | BSD 3-Clause (embedded in the file's `license` field) |
| `cvss-v3.0.json` | https://www.first.org/cvss/cvss-v3.0.json | FIRST.ORG, Inc. | BSD 3-Clause (embedded) |
| `cvss-v3.1.json` | https://www.first.org/cvss/cvss-v3.1.json | FIRST.ORG, Inc. | BSD 3-Clause (embedded) |

The CSAF 2.0 schema references the three CVSS schemas by absolute URL
(`$ref: https://www.first.org/cvss/...`); `csaf_validate.py` resolves those
references to these local copies, so no network access is required.

The CSAF schema is JSON Schema Draft 2020-12; the CVSS schemas are Draft-07.
`csaf_validate.py` implements only the keyword subset these four files use and
fails closed (raises `SchemaError`) if an unsupported assertion keyword appears
after a schema update — so validation is never silently weakened.

Fetched 2026-12-03 for UNIFIRM. FIRST CVSS schema
copyright: "Copyright (c) 2021, FIRST.ORG, INC." (full BSD text in each file's
`license` field).

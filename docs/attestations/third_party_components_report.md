# Attestation form `third_party_components_report`

This page is generated from the Seetrex sources; do not edit it by hand.

The form of category `third_party_components_report` is read by the ruleset `cra-art13-third-party-components`.

Besides this form, the ruleset of this category needs a document of each of these kinds, and is not run without them: `sbom` (a software bill of materials).

The examples on this page were obtained with: an SBOM whose top-level component (`metadata.component`) has an entry in `dependencies` whose `dependsOn` lists at least one dependency.

With an SBOM with no top-level component (`metadata.component`) that has an entry in `dependencies` whose `dependsOn` lists a dependency instead, the filled form gives the result NO_VERDICT.

SATISFIED, AT_RISK and VIOLATED are results of the ruleset for the document; NO_VERDICT means that the ruleset gives no result for it; REFUSED means that the document is refused, for the reason shown, and no result is computed.

## The blank form

This is the template file of the category, byte for byte. Sent unchanged, it gives the result below.

```json
{
  "schema": "seetrex.attestation.v2",
  "category": "third_party_components_report",
  "attested_via": "person",
  "payload": {
    "due_diligence": {
      "process_documented": false,
      "applies_to_open_source": false
    },
    "component_vulnerabilities": {
      "upstream_reporting_defined": false,
      "remediation_per_annex1_part2": false,
      "fix_sharing_commitment": false
    }
  }
}
```

Result: VIOLATED.

## The fields

Each row is one member of the `payload` object; a path joins the names of nested members with a dot. In the column required, yes means that the member must be present and no means that it may be left out.

| path | type | required | asserts | provision | quote | note |
|---|---|---|---|---|---|---|
| `due_diligence` | object | yes | Groups the declarations on due diligence when integrating components sourced from third parties. | — | — | — |
| `due_diligence.process_documented` | boolean | yes | Due diligence is exercised, under a documented process, when integrating components sourced from third parties. | Article 13(5) | manufacturers shall exercise due diligence when integrating components sourced from third parties | — |
| `due_diligence.applies_to_open_source` | boolean | yes | The due diligence also covers components of free and open-source software that have not been made available on the market in the course of a commercial activity. | Article 13(5) | including when integrating components of free and open-source software that have not been made available on the market in the course of a commercial activity | — |
| `component_vulnerabilities` | object | yes | Groups the declarations on handling a vulnerability identified in an integrated component. | — | — | — |
| `component_vulnerabilities.upstream_reporting_defined` | boolean | yes | It is defined how a vulnerability identified in a component is reported to the person or entity manufacturing or maintaining it. | Article 13(6) | report the vulnerability to the person or entity manufacturing or maintaining the component | — |
| `component_vulnerabilities.remediation_per_annex1_part2` | boolean | yes | A vulnerability found in a component is addressed and remediated under the vulnerability handling requirements of Annex I, Part II. | Article 13(6) | address and remediate the vulnerability in accordance with the vulnerability handling requirements set out in Part II of Annex I | — |
| `component_vulnerabilities.fix_sharing_commitment` | boolean | yes | The manufacturer commits to share the code or documentation of a fix with the person or entity that manufactures or maintains the component. | Article 13(6) | they shall share the relevant code or documentation with the person or entity manufacturing or maintaining the component | — |

## The filled form

This is a `payload` object with every member present. Placed as the `payload` of the blank form, it gives the result below.

```json
{
  "component_vulnerabilities": {
    "fix_sharing_commitment": true,
    "remediation_per_annex1_part2": true,
    "upstream_reporting_defined": true
  },
  "due_diligence": {
    "applies_to_open_source": true,
    "process_documented": true
  }
}
```

Result: SATISFIED.

## Examples

Each example starts from the filled form, sets each changed path to the value shown and leaves out each omitted path; nothing else changes.

| id | changed (path = value; ...) | omitted | result | reason |
|---|---|---|---|---|
| E1 | `due_diligence.process_documented` = `false` | — | VIOLATED | — |
| E2 | `due_diligence.applies_to_open_source` = `false` | — | VIOLATED | — |
| E3 | `component_vulnerabilities.upstream_reporting_defined` = `false` | — | VIOLATED | — |
| E4 | `component_vulnerabilities.remediation_per_annex1_part2` = `false` | — | VIOLATED | — |
| E5 | `component_vulnerabilities.fix_sharing_commitment` = `false` | — | AT_RISK | — |
| E6 | `due_diligence.process_documented` = `false`; `component_vulnerabilities.fix_sharing_commitment` = `false` | — | VIOLATED | — |
| E7 | — | `component_vulnerabilities.fix_sharing_commitment` | REFUSED | `attestation_payload_shape_invalid` |
| E8 | `due_diligence.applies_to_open_source` = `null` | — | REFUSED | `attestation_payload_shape_invalid` |
| E9 | — | `due_diligence` | REFUSED | `attestation_payload_shape_invalid` |
| E10 | — | `component_vulnerabilities` | REFUSED | `attestation_payload_shape_invalid` |

## Notices

These results are Seetrex's reading of what is declared in the form; they are not a conformity assessment, and Seetrex does not verify the declaration.

Publishing which declared values give which result shows how to obtain a result by declaring; that is inherent to a self-declaration. The declaration is the manufacturer's, and Seetrex does not verify it.

A result is stated only where the text or the examples of a page give it; nothing is stated about any other combination of values.

The contract file `bin/contract/attestation-contract-1.json` of this repository asks for the strict form of each value; the server also accepts some looser forms, which are not documented. The server refuses, for their shape, some values that file cannot express, including: a date, or the date part of a datetime, in the strict form that is no calendar day; an event form whose `lifecycle_status` is `in_progress` and that leaves out its `incident_ref`; the sha256 of an empty file as the `artifact_sha256` of `technical_documentation_report`.

Everything on these pages other than the quotations, the templates and the examples is Seetrex's wording, pending legal review. Quotations: Regulation (EU) 2024/2847, Official Journal text.

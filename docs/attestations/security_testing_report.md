# Attestation form `security_testing_report`

This page is generated from the Seetrex sources; do not edit it by hand.

The form of category `security_testing_report` is read by the ruleset `cra-annex1p2-testing-distribution`.

Besides this form, the ruleset of this category reads no other document.

SATISFIED, AT_RISK and VIOLATED are results of the ruleset for the document; NO_VERDICT means that the ruleset gives no result for it; REFUSED means that the document is refused, for the reason shown, and no result is computed.

## The blank form

This is the template file of the category, byte for byte. Sent unchanged, it gives the result below.

```json
{
  "schema": "seetrex.attestation.v2",
  "category": "security_testing_report",
  "attested_via": "person",
  "payload": {
    "security_testing": {
      "tests_applied": false,
      "reviews_applied": false,
      "regular_cadence_defined": false
    },
    "update_distribution": {
      "secure_mechanisms_in_place": false,
      "timely_remediation_ensured": false,
      "automatic_distribution": {
        "applicability_assessed": false,
        "applicable": false,
        "automatic_manner_provided": false
      }
    }
  }
}
```

Result: VIOLATED.

## The fields

Each row is one member of the `payload` object; a path joins the names of nested members with a dot. In the column required, yes means that the member must be present and no means that it may be left out.

| path | type | required | asserts | provision | quote | note |
|---|---|---|---|---|---|---|
| `security_testing` | object | yes | Groups the declarations on tests and reviews of the security of the product. | — | — | — |
| `security_testing.tests_applied` | boolean | yes | Security tests are applied to the product. | Annex I, Part II, point 3 | apply effective and regular tests and reviews of the security of the product with digital elements | — |
| `security_testing.reviews_applied` | boolean | yes | Security reviews are applied to the product. A document states this when it says that reviews of the security of the product are carried out by or for the manufacturer (for example, security code review or security audits); a statement that the code is open for anyone to inspect, or that a community audits it, does not state that reviews are applied, and neither does a general review of every change, unless the document says that the review checks security. | Annex I, Part II, point 3 | apply effective and regular tests and reviews of the security of the product with digital elements | — |
| `security_testing.regular_cadence_defined` | boolean | yes | The security tests and reviews follow a regular cadence that is defined and applied. | Annex I, Part II, point 3 | apply effective and regular tests and reviews of the security of the product with digital elements | — |
| `update_distribution` | object | yes | Groups the declarations on the distribution of updates for the product. | — | — | — |
| `update_distribution.secure_mechanisms_in_place` | boolean | yes | Mechanisms to securely distribute updates for the product are in place. | Annex I, Part II, point 7 | provide for mechanisms to securely distribute updates for products with digital elements | — |
| `update_distribution.timely_remediation_ensured` | boolean | yes | Vulnerabilities are fixed or mitigated in a timely manner. A document states this when it says that vulnerabilities are fixed or mitigated within a stated time, or promptly in words to that effect (for example, a time for each severity within which fixes are released, or fixes released as soon as possible); how short that time is, is not judged. A statement of intent rather than of practice (for example, that the manufacturer aims or tries to fix vulnerabilities as soon as possible, or will make a best effort to, or a time the document calls only an aim or a target), a promise it says is not guaranteed, or a statement that fixes are released with no word about when, does not state it; the general warranty disclaimer of a licence does not by itself take it away. | Annex I, Part II, point 7 | to ensure that vulnerabilities are fixed or mitigated in a timely manner | — |
| `update_distribution.automatic_distribution` | object | yes | Groups the declarations on distributing security updates in an automatic manner. | — | — | — |
| `update_distribution.automatic_distribution.applicability_assessed` | boolean | yes | The manufacturer has assessed whether distributing security updates in an automatic manner is applicable to the product. | Annex I, Part II, point 7 | where applicable for security updates, in an automatic manner | — |
| `update_distribution.automatic_distribution.applicable` | boolean | yes | Distributing security updates in an automatic manner is applicable to the product. | Annex I, Part II, point 7 | where applicable for security updates, in an automatic manner | — |
| `update_distribution.automatic_distribution.automatic_manner_provided` | boolean | yes | Security updates are distributed in an automatic manner. | Annex I, Part II, point 7 | where applicable for security updates, in an automatic manner | — |

## The filled form

This is a `payload` object with every member present. Placed as the `payload` of the blank form, it gives the result below.

```json
{
  "security_testing": {
    "regular_cadence_defined": true,
    "reviews_applied": true,
    "tests_applied": true
  },
  "update_distribution": {
    "automatic_distribution": {
      "applicability_assessed": true,
      "applicable": true,
      "automatic_manner_provided": true
    },
    "secure_mechanisms_in_place": true,
    "timely_remediation_ensured": true
  }
}
```

Result: SATISFIED.

## Examples

Each example starts from the filled form, sets each changed path to the value shown and leaves out each omitted path; nothing else changes.

| id | changed (path = value; ...) | omitted | result | reason |
|---|---|---|---|---|
| E1 | `security_testing.tests_applied` = `false` | — | VIOLATED | — |
| E2 | `security_testing.reviews_applied` = `false` | — | VIOLATED | — |
| E3 | `security_testing.regular_cadence_defined` = `false` | — | VIOLATED | — |
| E4 | `update_distribution.secure_mechanisms_in_place` = `false` | — | VIOLATED | — |
| E5 | `update_distribution.timely_remediation_ensured` = `false` | — | VIOLATED | — |
| E6 | `update_distribution.automatic_distribution.automatic_manner_provided` = `false` | — | VIOLATED | — |
| E7 | `update_distribution.automatic_distribution.applicable` = `false` | — | SATISFIED | — |
| E8 | `update_distribution.automatic_distribution.applicable` = `false`; `update_distribution.automatic_distribution.automatic_manner_provided` = `false` | — | SATISFIED | — |
| E9 | `update_distribution.automatic_distribution.applicability_assessed` = `false` | — | REFUSED | `document_not_evaluable` |
| E10 | `update_distribution.automatic_distribution.applicability_assessed` = `false`; `update_distribution.automatic_distribution.applicable` = `false` | — | AT_RISK | — |
| E11 | `update_distribution.automatic_distribution.applicability_assessed` = `false`; `update_distribution.automatic_distribution.applicable` = `false`; `security_testing.tests_applied` = `false` | — | VIOLATED | — |
| E12 | — | `security_testing.regular_cadence_defined` | REFUSED | `attestation_payload_shape_invalid` |
| E13 | `update_distribution.automatic_distribution.applicable` = `null` | — | REFUSED | `attestation_payload_shape_invalid` |
| E14 | — | `security_testing` | REFUSED | `attestation_payload_shape_invalid` |
| E15 | — | `update_distribution` | REFUSED | `attestation_payload_shape_invalid` |
| E16 | — | `update_distribution.automatic_distribution` | REFUSED | `attestation_payload_shape_invalid` |

## Notices

These results are Seetrex's reading of what is declared in the form; they are not a conformity assessment, and Seetrex does not verify the declaration.

Publishing which declared values give which result shows how to obtain a result by declaring; that is inherent to a self-declaration. The declaration is the manufacturer's, and Seetrex does not verify it.

A result is stated only where the text or the examples of a page give it; nothing is stated about any other combination of values.

The contract file `bin/contract/attestation-contract-1.json` of this repository asks for the strict form of each value; the server also accepts some looser forms, which are not documented. The server refuses, for their shape, some values that file cannot express, including: a date, or the date part of a datetime, in the strict form that is no calendar day; an event form whose `lifecycle_status` is `in_progress` and that leaves out its `incident_ref`; the sha256 of an empty file as the `artifact_sha256` of `technical_documentation_report`.

Everything on these pages other than the quotations, the templates and the examples is Seetrex's wording, pending legal review. Quotations: Regulation (EU) 2024/2847, Official Journal text.

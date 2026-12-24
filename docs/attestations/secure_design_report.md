# Attestation form `secure_design_report`

This page is generated from the Seetrex sources; do not edit it by hand.

The form of category `secure_design_report` is read by the ruleset `cra-annex1-secure-design`.

Besides this form, the ruleset of this category reads no other document.

SATISFIED, AT_RISK and VIOLATED are results of the ruleset for the document; NO_VERDICT means that the ruleset gives no result for it; REFUSED means that the document is refused, for the reason shown, and no result is computed.

## The blank form

This is the template file of the category, byte for byte. Sent unchanged, it gives the result below.

```json
{
  "schema": "seetrex.attestation.v2",
  "category": "secure_design_report",
  "attested_via": "person",
  "payload": {
    "risk_based_design": {
      "process_applied": false,
      "risk_assessment_documented": false
    },
    "attack_surface": {
      "limited": false,
      "external_interfaces_covered": false
    },
    "exploitation_mitigation": {
      "mechanisms_in_place": false
    }
  }
}
```

Result: VIOLATED.

## The fields

Each row is one member of the `payload` object; a path joins the names of nested members with a dot. In the column required, yes means that the member must be present and no means that it may be left out.

| path | type | required | asserts | provision | quote | note |
|---|---|---|---|---|---|---|
| `risk_based_design` | object | yes | Groups the declarations on designing, developing and producing the product on the basis of its cybersecurity risks. | — | — | — |
| `risk_based_design.process_applied` | boolean | yes | The product is designed, developed and produced under a process that ensures an appropriate level of cybersecurity based on the risks. | Annex I, Part I, point 1 | Products with digital elements shall be designed, developed and produced in such a way that they ensure an appropriate level of cybersecurity based on the risks | — |
| `risk_based_design.risk_assessment_documented` | boolean | yes | The cybersecurity risk assessment of the product is documented. | Article 13(3) | The cybersecurity risk assessment shall be documented | — |
| `attack_surface` | object | yes | Groups the declarations on limiting the attack surfaces of the product. | — | — | — |
| `attack_surface.limited` | boolean | yes | The attack surfaces of the product are limited by design, development and production. | Annex I, Part I, point 2(j) | be designed, developed and produced to limit attack surfaces | — |
| `attack_surface.external_interfaces_covered` | boolean | yes | The limitation of attack surfaces covers the external interfaces. | Annex I, Part I, point 2(j) | limit attack surfaces, including external interfaces | — |
| `exploitation_mitigation` | object | yes | Groups the declaration on exploitation mitigation mechanisms and techniques. | — | — | — |
| `exploitation_mitigation.mechanisms_in_place` | boolean | yes | Exploitation mitigation mechanisms and techniques are in place to reduce the impact of an incident. | Annex I, Part I, point 2(k) | reduce the impact of an incident using appropriate exploitation mitigation mechanisms and techniques | — |

## The filled form

This is a `payload` object with every member present. Placed as the `payload` of the blank form, it gives the result below.

```json
{
  "attack_surface": {
    "external_interfaces_covered": true,
    "limited": true
  },
  "exploitation_mitigation": {
    "mechanisms_in_place": true
  },
  "risk_based_design": {
    "process_applied": true,
    "risk_assessment_documented": true
  }
}
```

Result: SATISFIED.

## Examples

Each example starts from the filled form, sets each changed path to the value shown and leaves out each omitted path; nothing else changes.

| id | changed (path = value; ...) | omitted | result | reason |
|---|---|---|---|---|
| E1 | `risk_based_design.process_applied` = `false` | — | VIOLATED | — |
| E2 | `risk_based_design.risk_assessment_documented` = `false` | — | AT_RISK | — |
| E3 | `attack_surface.limited` = `false` | — | VIOLATED | — |
| E4 | `attack_surface.external_interfaces_covered` = `false` | — | VIOLATED | — |
| E5 | `exploitation_mitigation.mechanisms_in_place` = `false` | — | VIOLATED | — |
| E6 | `risk_based_design.process_applied` = `false`; `risk_based_design.risk_assessment_documented` = `false` | — | VIOLATED | — |
| E7 | — | `risk_based_design.risk_assessment_documented` | REFUSED | `attestation_payload_shape_invalid` |
| E8 | `attack_surface.limited` = `null` | — | REFUSED | `attestation_payload_shape_invalid` |
| E9 | — | `risk_based_design` | REFUSED | `attestation_payload_shape_invalid` |
| E10 | — | `attack_surface` | REFUSED | `attestation_payload_shape_invalid` |
| E11 | — | `exploitation_mitigation` | REFUSED | `attestation_payload_shape_invalid` |

## Notices

These results are Seetrex's reading of what is declared in the form; they are not a conformity assessment, and Seetrex does not verify the declaration.

Publishing which declared values give which result shows how to obtain a result by declaring; that is inherent to a self-declaration. The declaration is the manufacturer's, and Seetrex does not verify it.

A result is stated only where the text or the examples of a page give it; nothing is stated about any other combination of values.

The contract file `bin/contract/attestation-contract-1.json` of this repository asks for the strict form of each value; the server also accepts some looser forms, which are not documented. The server refuses, for their shape, some values that file cannot express, including: a date, or the date part of a datetime, in the strict form that is no calendar day; an event form whose `lifecycle_status` is `in_progress` and that leaves out its `incident_ref`; the sha256 of an empty file as the `artifact_sha256` of `technical_documentation_report`.

Everything on these pages other than the quotations, the templates and the examples is Seetrex's wording, pending legal review. Quotations: Regulation (EU) 2024/2847, Official Journal text.

# Attestation form `data_protection_report`

This page is generated from the Seetrex sources; do not edit it by hand.

The form of category `data_protection_report` is read by the ruleset `cra-annex1-access-data-protection`.

Besides this form, the ruleset of this category reads no other document.

SATISFIED, AT_RISK and VIOLATED are results of the ruleset for the document; NO_VERDICT means that the ruleset gives no result for it; REFUSED means that the document is refused, for the reason shown, and no result is computed.

## The blank form

This is the template file of the category, byte for byte. Sent unchanged, it gives the result below.

```json
{
  "schema": "seetrex.attestation.v2",
  "category": "data_protection_report",
  "attested_via": "person",
  "payload": {
    "access_control": {
      "mechanisms_present": false,
      "reports_unauthorised_access": false
    },
    "data_confidentiality": {
      "protected": false
    },
    "data_integrity": {
      "protected": false,
      "reports_corruptions": false
    },
    "data_minimisation": {
      "applied": false
    }
  }
}
```

Result: VIOLATED.

## The fields

Each row is one member of the `payload` object; a path joins the names of nested members with a dot. In the column required, yes means that the member must be present and no means that it may be left out.

| path | type | required | asserts | provision | quote | note |
|---|---|---|---|---|---|---|
| `access_control` | object | yes | Groups the declarations on protection from unauthorised access. | — | — | — |
| `access_control.mechanisms_present` | boolean | yes | Appropriate control mechanisms protect the product from unauthorised access. | Annex I, Part I, point 2(d) | ensure protection from unauthorised access by appropriate control mechanisms | — |
| `access_control.reports_unauthorised_access` | boolean | yes | The product reports on possible unauthorised access. | Annex I, Part I, point 2(d) | and report on possible unauthorised access | — |
| `data_confidentiality` | object | yes | Groups the declaration on the confidentiality of data. | — | — | — |
| `data_confidentiality.protected` | boolean | yes | The confidentiality of stored, transmitted or otherwise processed data is protected. | Annex I, Part I, point 2(e) | protect the confidentiality of stored, transmitted or otherwise processed data | — |
| `data_integrity` | object | yes | Groups the declarations on the integrity of data, commands, programs and configuration. | — | — | — |
| `data_integrity.protected` | boolean | yes | The integrity of data, commands, programs and configuration is protected against manipulation or modification the user has not authorised. | Annex I, Part I, point 2(f) | protect the integrity of stored, transmitted or otherwise processed data, personal or other, commands, programs and configuration against any manipulation or modification not authorised by the user | — |
| `data_integrity.reports_corruptions` | boolean | yes | The product reports on corruptions of data, commands, programs or configuration. | Annex I, Part I, point 2(f) | not authorised by the user, and report on corruptions | — |
| `data_minimisation` | object | yes | Groups the declaration on data minimisation. | — | — | — |
| `data_minimisation.applied` | boolean | yes | The product processes only data that are adequate, relevant and limited to what is necessary for its intended purpose. | Annex I, Part I, point 2(g) | process only data, personal or other, that are adequate, relevant and limited to what is necessary in relation to the intended purpose | — |

## The filled form

This is a `payload` object with every member present. Placed as the `payload` of the blank form, it gives the result below.

```json
{
  "access_control": {
    "mechanisms_present": true,
    "reports_unauthorised_access": true
  },
  "data_confidentiality": {
    "protected": true
  },
  "data_integrity": {
    "protected": true,
    "reports_corruptions": true
  },
  "data_minimisation": {
    "applied": true
  }
}
```

Result: SATISFIED.

## Examples

Each example starts from the filled form, sets each changed path to the value shown and leaves out each omitted path; nothing else changes.

| id | changed (path = value; ...) | omitted | result | reason |
|---|---|---|---|---|
| E1 | `access_control.mechanisms_present` = `false` | — | VIOLATED | — |
| E2 | `access_control.reports_unauthorised_access` = `false` | — | AT_RISK | — |
| E3 | `data_confidentiality.protected` = `false` | — | VIOLATED | — |
| E4 | `data_integrity.protected` = `false` | — | VIOLATED | — |
| E5 | `data_integrity.reports_corruptions` = `false` | — | AT_RISK | — |
| E6 | `data_minimisation.applied` = `false` | — | VIOLATED | — |
| E7 | `access_control.reports_unauthorised_access` = `false`; `data_integrity.reports_corruptions` = `false` | — | AT_RISK | — |
| E8 | `access_control.mechanisms_present` = `false`; `access_control.reports_unauthorised_access` = `false` | — | VIOLATED | — |
| E9 | — | `data_integrity.reports_corruptions` | REFUSED | `attestation_payload_shape_invalid` |
| E10 | `data_confidentiality.protected` = `null` | — | REFUSED | `attestation_payload_shape_invalid` |
| E11 | — | `access_control` | REFUSED | `attestation_payload_shape_invalid` |
| E12 | — | `data_confidentiality` | REFUSED | `attestation_payload_shape_invalid` |
| E13 | — | `data_integrity` | REFUSED | `attestation_payload_shape_invalid` |
| E14 | — | `data_minimisation` | REFUSED | `attestation_payload_shape_invalid` |

## Notices

These results are Seetrex's reading of what is declared in the form; they are not a conformity assessment, and Seetrex does not verify the declaration.

Publishing which declared values give which result shows how to obtain a result by declaring; that is inherent to a self-declaration. The declaration is the manufacturer's, and Seetrex does not verify it.

A result is stated only where the text or the examples of a page give it; nothing is stated about any other combination of values.

The contract file `bin/contract/attestation-contract-1.json` of this repository asks for the strict form of each value; the server also accepts some looser forms, which are not documented. The server refuses, for their shape, some values that file cannot express, including: a date, or the date part of a datetime, in the strict form that is no calendar day; an event form whose `lifecycle_status` is `in_progress` and that leaves out its `incident_ref`; the sha256 of an empty file as the `artifact_sha256` of `technical_documentation_report`.

Everything on these pages other than the quotations, the templates and the examples is Seetrex's wording, pending legal review. Quotations: Regulation (EU) 2024/2847, Official Journal text.

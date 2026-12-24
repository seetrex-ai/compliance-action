# Attestation form `availability_resilience_report`

This page is generated from the Seetrex sources; do not edit it by hand.

The form of category `availability_resilience_report` is read by the ruleset `cra-annex1-availability-resilience`.

Besides this form, the ruleset of this category reads no other document.

SATISFIED, AT_RISK and VIOLATED are results of the ruleset for the document; NO_VERDICT means that the ruleset gives no result for it; REFUSED means that the document is refused, for the reason shown, and no result is computed.

## The blank form

This is the template file of the category, byte for byte. Sent unchanged, it gives the result below.

```json
{
  "schema": "seetrex.attestation.v2",
  "category": "availability_resilience_report",
  "attested_via": "person",
  "payload": {
    "availability_protection": {
      "essential_functions_protected": false,
      "post_incident_availability": false
    },
    "dos_resilience": {
      "measures_in_place": false
    },
    "network_impact": {
      "minimised": false
    }
  }
}
```

Result: VIOLATED.

## The fields

Each row is one member of the `payload` object; a path joins the names of nested members with a dot. In the column required, yes means that the member must be present and no means that it may be left out.

| path | type | required | asserts | provision | quote | note |
|---|---|---|---|---|---|---|
| `availability_protection` | object | yes | Groups the declarations on the availability of the essential and basic functions of the product. | — | — | — |
| `availability_protection.essential_functions_protected` | boolean | yes | The availability of the essential and basic functions of the product is protected. | Annex I, Part I, point 2(h) | protect the availability of essential and basic functions | — |
| `availability_protection.post_incident_availability` | boolean | yes | The essential and basic functions remain available also after an incident. | Annex I, Part I, point 2(h) | protect the availability of essential and basic functions, also after an incident | — |
| `dos_resilience` | object | yes | Groups the declaration on resilience and mitigation measures against denial-of-service attacks. | — | — | — |
| `dos_resilience.measures_in_place` | boolean | yes | Resilience and mitigation measures against denial-of-service attacks are in place. | Annex I, Part I, point 2(h) | including through resilience and mitigation measures against denial-of-service attacks | — |
| `network_impact` | object | yes | Groups the declaration on the impact of the product on the availability of services provided by other devices or networks. | — | — | — |
| `network_impact.minimised` | boolean | yes | The negative impact of the product and of connected devices on the availability of services provided by other devices or networks is minimised. | Annex I, Part I, point 2(i) | minimise the negative impact by the products themselves or connected devices on the availability of services provided by other devices or networks | — |

## The filled form

This is a `payload` object with every member present. Placed as the `payload` of the blank form, it gives the result below.

```json
{
  "availability_protection": {
    "essential_functions_protected": true,
    "post_incident_availability": true
  },
  "dos_resilience": {
    "measures_in_place": true
  },
  "network_impact": {
    "minimised": true
  }
}
```

Result: SATISFIED.

## Examples

Each example starts from the filled form, sets each changed path to the value shown and leaves out each omitted path; nothing else changes.

| id | changed (path = value; ...) | omitted | result | reason |
|---|---|---|---|---|
| E1 | `availability_protection.essential_functions_protected` = `false` | — | VIOLATED | — |
| E2 | `availability_protection.post_incident_availability` = `false` | — | AT_RISK | — |
| E3 | `dos_resilience.measures_in_place` = `false` | — | VIOLATED | — |
| E4 | `network_impact.minimised` = `false` | — | VIOLATED | — |
| E5 | `availability_protection.essential_functions_protected` = `false`; `availability_protection.post_incident_availability` = `false` | — | VIOLATED | — |
| E6 | — | `availability_protection.post_incident_availability` | REFUSED | `attestation_payload_shape_invalid` |
| E7 | `network_impact.minimised` = `null` | — | REFUSED | `attestation_payload_shape_invalid` |
| E8 | — | `availability_protection` | REFUSED | `attestation_payload_shape_invalid` |
| E9 | — | `dos_resilience` | REFUSED | `attestation_payload_shape_invalid` |
| E10 | — | `network_impact` | REFUSED | `attestation_payload_shape_invalid` |

## Notices

These results are Seetrex's reading of what is declared in the form; they are not a conformity assessment, and Seetrex does not verify the declaration.

Publishing which declared values give which result shows how to obtain a result by declaring; that is inherent to a self-declaration. The declaration is the manufacturer's, and Seetrex does not verify it.

A result is stated only where the text or the examples of a page give it; nothing is stated about any other combination of values.

The contract file `bin/contract/attestation-contract-1.json` of this repository asks for the strict form of each value; the server also accepts some looser forms, which are not documented. The server refuses, for their shape, some values that file cannot express, including: a date, or the date part of a datetime, in the strict form that is no calendar day; an event form whose `lifecycle_status` is `in_progress` and that leaves out its `incident_ref`; the sha256 of an empty file as the `artifact_sha256` of `technical_documentation_report`.

Everything on these pages other than the quotations, the templates and the examples is Seetrex's wording, pending legal review. Quotations: Regulation (EU) 2024/2847, Official Journal text.

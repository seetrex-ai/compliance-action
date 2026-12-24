# Attestation form `monitoring_lifecycle_report`

This page is generated from the Seetrex sources; do not edit it by hand.

The form of category `monitoring_lifecycle_report` is read by the ruleset `cra-annex1-monitoring-lifecycle`.

Besides this form, the ruleset of this category also reads a document of these kinds when one is in force: `vuln_scan` (a vulnerability scan). When none is in force, the ruleset is run without it; in a push that declares that document left out, or that carries one over its size limit, the ruleset gives no result.

The examples on this page were obtained with: no vulnerability scan.

SATISFIED, AT_RISK and VIOLATED are results of the ruleset for the document; NO_VERDICT means that the ruleset gives no result for it; REFUSED means that the document is refused, for the reason shown, and no result is computed.

The vulnerability scan that the Action sends can change the result of this form: when the scan has a finding of severity CRITICAL that was published at least 8 days before the push, with or without a fixed version, a result that would be SATISFIED is AT_RISK. No other finding changes the result, and no finding changes a result other than SATISFIED.

## The blank form

This is the template file of the category, byte for byte. Sent unchanged, it gives the result below.

```json
{
  "schema": "seetrex.attestation.v2",
  "category": "monitoring_lifecycle_report",
  "attested_via": "person",
  "payload": {
    "market_availability": {
      "no_known_exploitable_vulnerabilities": false
    },
    "activity_monitoring": {
      "recording_enabled": false,
      "covers_data_services_functions_access": false,
      "user_opt_out_mechanism": false
    },
    "data_lifecycle": {
      "secure_permanent_removal": false,
      "transfer_applicable": false,
      "secure_transfer": false
    }
  }
}
```

Result: VIOLATED.

## The fields

Each row is one member of the `payload` object; a path joins the names of nested members with a dot. In the column required, yes means that the member must be present and no means that it may be left out.

| path | type | required | asserts | provision | quote | note |
|---|---|---|---|---|---|---|
| `market_availability` | object | yes | Groups the declaration on known exploitable vulnerabilities when the product is made available on the market. | — | — | — |
| `market_availability.no_known_exploitable_vulnerabilities` | boolean | yes | The product is made available on the market without known exploitable vulnerabilities. | Annex I, Part I, point 2(a) | be made available on the market without known exploitable vulnerabilities | — |
| `activity_monitoring` | object | yes | Groups the declarations on recording and monitoring relevant internal activity of the product. | — | — | — |
| `activity_monitoring.recording_enabled` | boolean | yes | Relevant internal activity of the product is recorded and monitored. | Annex I, Part I, point 2(l) | provide security related information by recording and monitoring relevant internal activity | — |
| `activity_monitoring.covers_data_services_functions_access` | boolean | yes | The recording covers access to and modification of data, services and functions. | Annex I, Part I, point 2(l) | including the access to or modification of data, services or functions | — |
| `activity_monitoring.user_opt_out_mechanism` | boolean | yes | The user has an opt-out mechanism for the recording and monitoring. | Annex I, Part I, point 2(l) | with an opt-out mechanism for the user | — |
| `data_lifecycle` | object | yes | Groups the declarations on removing data and settings and on transferring data to other products or systems. | — | — | — |
| `data_lifecycle.secure_permanent_removal` | boolean | yes | Users can securely and easily remove all data and settings on a permanent basis. | Annex I, Part I, point 2(m) | provide the possibility for users to securely and easily remove on a permanent basis all data and settings | — |
| `data_lifecycle.transfer_applicable` | boolean | yes | Data of the product can be transferred to other products or systems. | Annex I, Part I, point 2(m) | where such data can be transferred to other products or systems | — |
| `data_lifecycle.secure_transfer` | boolean | yes | The transfer of data to other products or systems is done in a secure manner. | Annex I, Part I, point 2(m) | ensure that this is done in a secure manner | — |

## The filled form

This is a `payload` object with every member present. Placed as the `payload` of the blank form, it gives the result below.

```json
{
  "activity_monitoring": {
    "covers_data_services_functions_access": true,
    "recording_enabled": true,
    "user_opt_out_mechanism": true
  },
  "data_lifecycle": {
    "secure_permanent_removal": true,
    "secure_transfer": true,
    "transfer_applicable": true
  },
  "market_availability": {
    "no_known_exploitable_vulnerabilities": true
  }
}
```

Result: SATISFIED.

## Examples

Each example starts from the filled form, sets each changed path to the value shown and leaves out each omitted path; nothing else changes.

| id | changed (path = value; ...) | omitted | result | reason |
|---|---|---|---|---|
| E1 | `market_availability.no_known_exploitable_vulnerabilities` = `false` | — | VIOLATED | — |
| E2 | `activity_monitoring.recording_enabled` = `false` | — | VIOLATED | — |
| E3 | `activity_monitoring.covers_data_services_functions_access` = `false` | — | VIOLATED | — |
| E4 | `activity_monitoring.user_opt_out_mechanism` = `false` | — | AT_RISK | — |
| E5 | `data_lifecycle.secure_permanent_removal` = `false` | — | VIOLATED | — |
| E6 | `data_lifecycle.secure_transfer` = `false` | — | VIOLATED | — |
| E7 | `data_lifecycle.transfer_applicable` = `false` | — | SATISFIED | — |
| E8 | `data_lifecycle.transfer_applicable` = `false`; `data_lifecycle.secure_transfer` = `false` | — | SATISFIED | — |
| E9 | `activity_monitoring.user_opt_out_mechanism` = `false`; `activity_monitoring.recording_enabled` = `false` | — | VIOLATED | — |
| E10 | — | `data_lifecycle.secure_transfer` | REFUSED | `attestation_payload_shape_invalid` |
| E11 | `data_lifecycle.transfer_applicable` = `null` | — | REFUSED | `attestation_payload_shape_invalid` |
| E12 | — | `market_availability` | REFUSED | `attestation_payload_shape_invalid` |
| E13 | — | `activity_monitoring` | REFUSED | `attestation_payload_shape_invalid` |
| E14 | — | `data_lifecycle` | REFUSED | `attestation_payload_shape_invalid` |

## Notices

These results are Seetrex's reading of what is declared in the form; they are not a conformity assessment, and Seetrex does not verify the declaration.

Publishing which declared values give which result shows how to obtain a result by declaring; that is inherent to a self-declaration. The declaration is the manufacturer's, and Seetrex does not verify it.

A result is stated only where the text or the examples of a page give it; nothing is stated about any other combination of values.

The contract file `bin/contract/attestation-contract-1.json` of this repository asks for the strict form of each value; the server also accepts some looser forms, which are not documented. The server refuses, for their shape, some values that file cannot express, including: a date, or the date part of a datetime, in the strict form that is no calendar day; an event form whose `lifecycle_status` is `in_progress` and that leaves out its `incident_ref`; the sha256 of an empty file as the `artifact_sha256` of `technical_documentation_report`.

Everything on these pages other than the quotations, the templates and the examples is Seetrex's wording, pending legal review. Quotations: Regulation (EU) 2024/2847, Official Journal text.

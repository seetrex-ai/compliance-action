# Attestation form `severe_incident_report`

This page is generated from the Seetrex sources; do not edit it by hand.

This form records a notification of a severe incident that you have already completed, its final report included; sending it to Seetrex notifies no authority. If you have no such completed notification to record, do not add this file to your repository.

While no form of this category has been recorded for your repository, the obligation that reads it has the status `no_event`. That status is not a result: it says that nothing was evaluated, not that no event took place.

Only one form of this category is in force at a time: a form recorded later takes the place of the earlier one, whose result stays in the record. Leaving the file out does not withdraw a form that was recorded earlier: that form stays in force, and the status does not go back to `no_event`.

Do not send the blank form below as it is: its dates are placeholders, and the server refuses it for the reason `document_not_evaluable`.

The form of category `severe_incident_report` is read by the ruleset `cra-art14-severe-incident-reporting`.

Besides this form, the ruleset of this category reads no other document.

SATISFIED, AT_RISK and VIOLATED are results of the ruleset for the document; NO_VERDICT means that the ruleset gives no result for it; REFUSED means that the document is refused, for the reason shown, and no result is computed.

## The blank form

This is the template file of the category, byte for byte. Sent unchanged, it gives the result below.

```json
{
  "schema": "seetrex.attestation.v2",
  "category": "severe_incident_report",
  "attested_via": "person",
  "payload": {
    "lifecycle_status": "completed",
    "incident": {
      "aware_at": "1970-01-02T00:00:00Z",
      "early_warning_submitted_at": "1970-01-01T00:00:00Z",
      "incident_notification_submitted_at": "1970-01-01T00:00:00Z",
      "final_report_submitted_at": "1970-01-01T00:00:00Z",
      "severity_basis": "sensitive_data_or_functions_cia",
      "notified_csirt_coordinator": false,
      "notified_enisa": false,
      "via_single_reporting_platform": false,
      "impacted_users_informed": false
    }
  }
}
```

Result: REFUSED; reason: `document_not_evaluable`.

## The fields

Each row is one member of the `payload` object; a path joins the names of nested members with a dot. In the column required, yes means that the member must be present and no means that it may be left out.

| path | type | required | asserts | provision | quote | note |
|---|---|---|---|---|---|---|
| `lifecycle_status` | enum: completed, in_progress or null | no | Whether the record is of a notification cycle that has been completed or that is still in progress. | Article 14(4) | For the purposes of the notification referred to in paragraph 3, the manufacturer shall submit | — |
| `incident` | object | yes | Groups the declarations on one notification cycle of a severe incident. | — | — | — |
| `incident.incident_ref` | string matching `^[A-Za-z0-9][A-Za-z0-9._:-]{0,63}$` or null | no; yes when `lifecycle_status` = `"in_progress"` | The reference the manufacturer gives to this record. | — | — | — |
| `incident.aware_at` | datetime | yes | The instant at which the manufacturer became aware of the severe incident. | Article 14(3) | A manufacturer shall notify any severe incident having an impact on the security of the product with digital elements that it becomes aware of | — |
| `incident.early_warning_submitted_at` | datetime | yes | The instant at which the early warning notification of the severe incident was submitted. | Article 14(4)(a) | an early warning notification of a severe incident having an impact on the security of the product with digital elements, without undue delay and in any event within 24 hours of the manufacturer becoming aware of it | — |
| `incident.incident_notification_submitted_at` | datetime | yes | The instant at which the incident notification was submitted. | Article 14(4)(b) | an incident notification, without undue delay and in any event within 72 hours of the manufacturer becoming aware of the incident | — |
| `incident.final_report_submitted_at` | datetime | yes | The instant at which the final report was submitted. | Article 14(4)(c) | a final report, within one month after the submission of the incident notification under point (b) | — |
| `incident.severity_basis` | enum: sensitive_data_or_functions_cia, malicious_code | yes | The ground on which the incident is considered to be severe. | Article 14(5) | an incident having an impact on the security of the product with digital elements shall be considered to be severe where | — |
| `incident.notified_csirt_coordinator` | boolean | yes | The incident was notified to the CSIRT designated as coordinator. | Article 14(3) | severe incident having an impact on the security of the product with digital elements that it becomes aware of simultaneously to the CSIRT designated as coordinator | — |
| `incident.notified_enisa` | boolean | yes | The incident was notified to ENISA. | Article 14(3) | the security of the product with digital elements that it becomes aware of simultaneously to the CSIRT designated as coordinator, in accordance with paragraph 7 of this Article, and to ENISA | — |
| `incident.via_single_reporting_platform` | boolean | yes | The incident was notified via the single reporting platform. | Article 14(3) | The manufacturer shall notify that incident via the single reporting platform established pursuant to Article 16 | — |
| `incident.impacted_users_informed` | boolean | yes | The impacted users of the product were informed of the incident. | Article 14(8) | the manufacturer shall inform the impacted users of the product with digital elements, and where appropriate all users, of that vulnerability or incident | — |

## The filled form

This is a `payload` object with every member present. Placed as the `payload` of the blank form, it gives the result below.

```json
{
  "incident": {
    "aware_at": "2026-11-02T08:00:00Z",
    "early_warning_submitted_at": "2026-11-02T20:00:00Z",
    "final_report_submitted_at": "2026-11-20T08:00:00Z",
    "impacted_users_informed": true,
    "incident_notification_submitted_at": "2026-11-04T08:00:00Z",
    "incident_ref": "INC-1",
    "notified_csirt_coordinator": true,
    "notified_enisa": true,
    "severity_basis": "sensitive_data_or_functions_cia",
    "via_single_reporting_platform": true
  },
  "lifecycle_status": "completed"
}
```

Result: SATISFIED.

## Examples

Each example starts from the filled form, sets each changed path to the value shown and leaves out each omitted path; nothing else changes.

| id | changed (path = value; ...) | omitted | result | reason |
|---|---|---|---|---|
| E1 | `incident.aware_at` = `"2026-11-01T08:00:00Z"` | — | VIOLATED | — |
| E2 | `incident.early_warning_submitted_at` = `"2026-11-03T09:00:00Z"` | — | VIOLATED | — |
| E3 | `incident.incident_notification_submitted_at` = `"2026-11-05T09:00:00Z"` | — | VIOLATED | — |
| E4 | `incident.final_report_submitted_at` = `"2026-12-05T08:00:00Z"` | — | VIOLATED | — |
| E5 | `incident.notified_csirt_coordinator` = `false` | — | VIOLATED | — |
| E6 | `incident.notified_enisa` = `false` | — | VIOLATED | — |
| E7 | `incident.via_single_reporting_platform` = `false` | — | AT_RISK | — |
| E8 | `incident.impacted_users_informed` = `false` | — | AT_RISK | — |
| E9 | `lifecycle_status` = `"in_progress"` | — | REFUSED | `event_record_in_progress` |
| E10 | `lifecycle_status` = `"in_progress"` | `incident.incident_ref` | REFUSED | `attestation_payload_shape_invalid` |
| E11 | `lifecycle_status` = `null` | — | SATISFIED | — |
| E12 | — | `lifecycle_status` | SATISFIED | — |
| E13 | `lifecycle_status` = `"closed"` | — | REFUSED | `attestation_payload_shape_invalid` |
| E14 | — | `incident.incident_ref` | SATISFIED | — |
| E15 | `incident.incident_ref` = `null` | — | SATISFIED | — |
| E16 | `incident.incident_ref` = `"INC 1"` | — | REFUSED | `attestation_payload_shape_invalid` |
| E17 | `incident.aware_at` = `"2026-11-02T21:00:00Z"` | — | REFUSED | `document_not_evaluable` |
| E18 | `incident.aware_at` = `"2026-11-02"` | — | REFUSED | `attestation_payload_shape_invalid` |
| E19 | `incident.early_warning_submitted_at` = `"2026-11-04T09:00:00Z"` | — | REFUSED | `document_not_evaluable` |
| E20 | `incident.final_report_submitted_at` = `"2026-11-04T07:00:00Z"` | — | REFUSED | `document_not_evaluable` |
| E21 | `incident.early_warning_submitted_at` = `"2026-11-02"` | — | REFUSED | `attestation_payload_shape_invalid` |
| E22 | `incident.incident_notification_submitted_at` = `"2026-11-04"` | — | REFUSED | `attestation_payload_shape_invalid` |
| E23 | `incident.final_report_submitted_at` = `"2026-11-20"` | — | REFUSED | `attestation_payload_shape_invalid` |
| E24 | `incident.severity_basis` = `"malicious_code"` | — | SATISFIED | — |
| E25 | `incident.severity_basis` = `"other"` | — | REFUSED | `attestation_payload_shape_invalid` |
| E26 | `incident.notified_csirt_coordinator` = `false`; `incident.notified_enisa` = `false` | — | VIOLATED | — |
| E27 | `incident.via_single_reporting_platform` = `false`; `incident.impacted_users_informed` = `false` | — | AT_RISK | — |
| E28 | `incident.notified_enisa` = `false`; `incident.impacted_users_informed` = `false` | — | VIOLATED | — |
| E29 | — | `incident.impacted_users_informed` | REFUSED | `attestation_payload_shape_invalid` |
| E30 | `incident.impacted_users_informed` = `null` | — | REFUSED | `attestation_payload_shape_invalid` |
| E31 | — | `incident.aware_at` | REFUSED | `attestation_payload_shape_invalid` |
| E32 | — | `incident` | REFUSED | `attestation_payload_shape_invalid` |

## Notices

These results are Seetrex's reading of what is declared in the form; they are not a conformity assessment, and Seetrex does not verify the declaration.

Publishing which declared values give which result shows how to obtain a result by declaring; that is inherent to a self-declaration. The declaration is the manufacturer's, and Seetrex does not verify it.

A result is stated only where the text or the examples of a page give it; nothing is stated about any other combination of values.

The contract file `bin/contract/attestation-contract-1.json` of this repository asks for the strict form of each value; the server also accepts some looser forms, which are not documented. The server refuses, for their shape, some values that file cannot express, including: a date, or the date part of a datetime, in the strict form that is no calendar day; an event form whose `lifecycle_status` is `in_progress` and that leaves out its `incident_ref`; the sha256 of an empty file as the `artifact_sha256` of `technical_documentation_report`.

Everything on these pages other than the quotations, the templates and the examples is Seetrex's wording, pending legal review. Quotations: Regulation (EU) 2024/2847, Official Journal text.

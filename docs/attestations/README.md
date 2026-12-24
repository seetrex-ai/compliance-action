# Attestation forms

This page is generated from the Seetrex sources; do not edit it by hand.

Each attestation form has one page, listed below by category. A page shows the blank form and its result, the fields, a filled form and its result, and examples with their results.

The templates are in [`attestations/templates/`](../../attestations/templates/) and the shape contract is [`bin/contract/attestation-contract-1.json`](../../bin/contract/attestation-contract-1.json); both paths are from the root of this repository.

- [`third_party_components_report`](third_party_components_report.md)
- [`security_updates_policy`](security_updates_policy.md)
- [`data_protection_report`](data_protection_report.md)
- [`availability_resilience_report`](availability_resilience_report.md)
- [`monitoring_lifecycle_report`](monitoring_lifecycle_report.md)
- [`secure_config_report`](secure_config_report.md)
- [`secure_design_report`](secure_design_report.md)
- [`cvd_disclosure_report`](cvd_disclosure_report.md)
- [`security_testing_report`](security_testing_report.md)
- [`user_information_report`](user_information_report.md)
- [`conformity_declaration_report`](conformity_declaration_report.md)
- [`manufacturer_governance_report`](manufacturer_governance_report.md)
- [`technical_documentation_report`](technical_documentation_report.md)
- [`vulnerability_notification_report`](vulnerability_notification_report.md)
- [`severe_incident_report`](severe_incident_report.md)

## How to send the forms

Commit the forms in the folder `.seetrex/attestations/` of your repository. The Action v1.2.0 sends them only on a push to the default branch. It sends every `*.json` file that is directly in that folder in the pushed commit as a form, so keep no other `*.json` file there. If there are more than 32 of them, the Action fails and sends neither the forms nor its scans. A symbolic link in that folder is not sent. Apart from the ending `.json`, the file name does not matter: the member `category` inside the form says which form it is. Send at most one form of each category: the server refuses a push that carries two.

Add a form only when you have something to declare in it. Two forms record a notification that you have already completed, its final report included: `vulnerability_notification_report`, of an actively exploited vulnerability, and `severe_incident_report`, of a severe incident. Add each of the two only to record such a completed notification. While the notification is in progress, do not add the form: the server refuses a form whose `lifecycle_status` is `in_progress`, and the whole push with it. Sending these forms to Seetrex notifies no authority. While no form of one of these two categories has been recorded for your repository, the obligation that reads it has the status `no_event`, which is not a result and does not say that no event took place.

Fill in a form before you commit it. Except for the two forms above, the server accepts a blank form and records it with the result VIOLATED. A result, VIOLATED included, does not make the push or the workflow run fail; a refusal or an error can.

If your product has not been placed on the market yet, or its EU declaration of conformity is not signed yet, first read what the pages of `security_updates_policy`, `conformity_declaration_report` and `technical_documentation_report` say before the blank form.

A refused form can make the server refuse the whole push, so that the other forms of that push are not recorded either. Correct a refused form or leave it out. Leaving a form out does not withdraw a form of the same category that was recorded earlier.

The reason `document_not_evaluable` means that a document has the expected shape but the server could not evaluate what it says, so it computed no result. One example is a form whose dates contradict each other, as in the blank forms of `vulnerability_notification_report` and `severe_incident_report`. For this refusal the log of the Action v1.2.0 names neither the reason nor the form; it shows two lines: `Seetrex rejected the request as malformed (400): nothing was recorded.` and `Seetrex said: a document could not be evaluated`.

The member `attested_via` says who produced the form: `person`, a person wrote it; `tool`, a tool generated it; `reader+person`, the automatic reader of Seetrex proposed it and a person merged it. The blank forms carry `person`. The member may be left out.

Write a date as `YYYY-MM-DD`, for example `2026-11-02`. Write a datetime as the date, the letter `T`, the time with seconds and the letter `Z` for UTC, for example `2026-11-02T08:00:00Z`; an offset such as `+01:00` can take the place of `Z`.

## Notices

These results are Seetrex's reading of what is declared in the form; they are not a conformity assessment, and Seetrex does not verify the declaration.

Publishing which declared values give which result shows how to obtain a result by declaring; that is inherent to a self-declaration. The declaration is the manufacturer's, and Seetrex does not verify it.

A result is stated only where the text or the examples of a page give it; nothing is stated about any other combination of values.

The contract file `bin/contract/attestation-contract-1.json` of this repository asks for the strict form of each value; the server also accepts some looser forms, which are not documented. The server refuses, for their shape, some values that file cannot express, including: a date, or the date part of a datetime, in the strict form that is no calendar day; an event form whose `lifecycle_status` is `in_progress` and that leaves out its `incident_ref`; the sha256 of an empty file as the `artifact_sha256` of `technical_documentation_report`.

Everything on these pages other than the quotations, the templates and the examples is Seetrex's wording, pending legal review. Quotations: Regulation (EU) 2024/2847, Official Journal text.

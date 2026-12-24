# Attestation form `security_updates_policy`

This page is generated from the Seetrex sources; do not edit it by hand.

The form of category `security_updates_policy` is read by the ruleset `cra-art13-security-updates`.

Besides this form, the ruleset of this category also reads a document of these kinds when one is in force: `vuln_scan` (a vulnerability scan). When none is in force, the ruleset is run without it; in a push that declares that document left out, or that carries one over its size limit, the ruleset gives no result.

The examples on this page were obtained with: no vulnerability scan.

SATISFIED, AT_RISK and VIOLATED are results of the ruleset for the document; NO_VERDICT means that the ruleset gives no result for it; REFUSED means that the document is refused, for the reason shown, and no result is computed.

This form is for a product that has already been placed on the market. Until then, leave the form out, and add it once the product has been placed on the market. The server refuses a form whose `policy.product_placed_on_market_at` is later than the current date in UTC, for the reason `document_not_evaluable`, and the whole push with it: nothing of that push is recorded.

While no form of this category has been recorded for your repository, the obligation that reads it has the status `not_documented`. That status is not a result: it says that there is no form to evaluate. Leaving the file out does not withdraw a form that was recorded earlier: that form stays in force; if it no longer describes the product, send a new one.

The vulnerability scan that the Action sends can change the result of this form: when the scan has a finding of severity CRITICAL or HIGH that has a fixed version and was published at least 31 days before the push, a result that would be SATISFIED is AT_RISK. No other finding changes the result, and no finding changes a result other than SATISFIED.

## The blank form

This is the template file of the category, byte for byte. Sent unchanged, it gives the result below.

```json
{
  "schema": "seetrex.attestation.v2",
  "category": "security_updates_policy",
  "attested_via": "person",
  "payload": {
    "policy": {
      "product_placed_on_market_at": "1970-01-01",
      "support_period_end_at": "1970-01-02",
      "expected_use_less_than_5y": false,
      "updates_free_of_charge": false,
      "updates_disseminated_without_delay": false,
      "advisory_messages_provided": false,
      "updates_retention_years": 0.0,
      "separation_from_functionality": {
        "technically_feasible": false,
        "provided_separately": false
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
| `policy` | object | yes | Groups the declarations of the security updates policy of the product. | — | — | — |
| `policy.product_placed_on_market_at` | date | yes | The date on which the product was placed on the market. | Article 13(8), first subparagraph | when placing a product with digital elements on the market, and for the support period | — |
| `policy.support_period_end_at` | date | yes | The date on which the support period of the product ends. | Article 13(8), third subparagraph | the support period shall be at least five years | — |
| `policy.expected_use_less_than_5y` | boolean | yes | The product is expected to be in use for less than five years. | Article 13(8), third subparagraph | Where the product with digital elements is expected to be in use for less than five years, the support period shall correspond to the expected use time | — |
| `policy.updates_free_of_charge` | boolean | yes | Security updates are provided to users free of charge. | Annex I, Part II, point 8 | unless otherwise agreed between a manufacturer and a business user in relation to a tailor-made product with digital elements, free of charge | — |
| `policy.updates_disseminated_without_delay` | boolean | yes | Security updates are disseminated without delay once they are available. | Annex I, Part II, point 8 | where security updates are available to address identified security issues, they are disseminated without delay | — |
| `policy.advisory_messages_provided` | boolean | yes | Security updates are accompanied by advisory messages that give users the relevant information. | Annex I, Part II, point 8 | accompanied by advisory messages providing users with the relevant information, including on potential action to be taken | — |
| `policy.updates_retention_years` | number | yes | The number of years each security update remains available after it has been issued. | Article 13(9) | remains available after it has been issued for a minimum of 10 years or for the remainder of the support period, whichever is longer | — |
| `policy.separation_from_functionality` | object or null | no | Groups the declarations on providing security updates separately from functionality updates. | — | — | — |
| `policy.separation_from_functionality.technically_feasible` | boolean | yes | Providing security updates separately from functionality updates is technically feasible for the product. | Annex I, Part II, point 2 | where technically feasible, new security updates shall be provided separately from functionality updates | — |
| `policy.separation_from_functionality.provided_separately` | boolean | yes | New security updates are provided separately from functionality updates. | Annex I, Part II, point 2 | where technically feasible, new security updates shall be provided separately from functionality updates | — |

## The filled form

This is a `payload` object with every member present. Placed as the `payload` of the blank form, it gives the result below.

```json
{
  "policy": {
    "advisory_messages_provided": true,
    "expected_use_less_than_5y": false,
    "product_placed_on_market_at": "2020-01-01",
    "separation_from_functionality": {
      "provided_separately": true,
      "technically_feasible": true
    },
    "support_period_end_at": "2025-01-01",
    "updates_disseminated_without_delay": true,
    "updates_free_of_charge": true,
    "updates_retention_years": 10.0
  }
}
```

Result: SATISFIED.

## Examples

Each example starts from the filled form, sets each changed path to the value shown and leaves out each omitted path; nothing else changes.

| id | changed (path = value; ...) | omitted | result | reason |
|---|---|---|---|---|
| E1 | `policy.product_placed_on_market_at` = `"2020-01-02"` | — | VIOLATED | — |
| E2 | `policy.product_placed_on_market_at` = `"2020-13-01"` | — | REFUSED | `attestation_payload_shape_invalid` |
| E3 | `policy.support_period_end_at` = `"2024-12-31"` | — | VIOLATED | — |
| E4 | `policy.support_period_end_at` = `"2019-12-31"` | — | REFUSED | `document_not_evaluable` |
| E5 | `policy.support_period_end_at` = `"2025-02-30"` | — | REFUSED | `attestation_payload_shape_invalid` |
| E6 | `policy.expected_use_less_than_5y` = `true` | — | SATISFIED | — |
| E7 | `policy.expected_use_less_than_5y` = `true`; `policy.support_period_end_at` = `"2024-12-31"` | — | SATISFIED | — |
| E8 | `policy.updates_free_of_charge` = `false` | — | VIOLATED | — |
| E9 | `policy.updates_disseminated_without_delay` = `false` | — | VIOLATED | — |
| E10 | `policy.advisory_messages_provided` = `false` | — | AT_RISK | — |
| E11 | `policy.updates_retention_years` = `9.0` | — | VIOLATED | — |
| E12 | `policy.updates_retention_years` = `-1.0` | — | REFUSED | `document_not_evaluable` |
| E13 | `policy.updates_retention_years` = `101.0` | — | REFUSED | `document_not_evaluable` |
| E14 | `policy.updates_retention_years` = `"10"` | — | REFUSED | `attestation_payload_shape_invalid` |
| E15 | `policy.separation_from_functionality.technically_feasible` = `false`; `policy.separation_from_functionality.provided_separately` = `false` | — | SATISFIED | — |
| E16 | `policy.separation_from_functionality.technically_feasible` = `false` | — | REFUSED | `document_not_evaluable` |
| E17 | `policy.separation_from_functionality.provided_separately` = `false` | — | VIOLATED | — |
| E18 | — | `policy.separation_from_functionality` | NO_VERDICT | — |
| E19 | `policy.separation_from_functionality` = `null` | — | NO_VERDICT | — |
| E20 | — | `policy.separation_from_functionality.provided_separately` | REFUSED | `attestation_payload_shape_invalid` |
| E21 | `policy.updates_free_of_charge` = `null` | — | REFUSED | `attestation_payload_shape_invalid` |
| E22 | — | `policy.advisory_messages_provided` | REFUSED | `attestation_payload_shape_invalid` |
| E23 | — | `policy` | REFUSED | `attestation_payload_shape_invalid` |

## Notices

These results are Seetrex's reading of what is declared in the form; they are not a conformity assessment, and Seetrex does not verify the declaration.

Publishing which declared values give which result shows how to obtain a result by declaring; that is inherent to a self-declaration. The declaration is the manufacturer's, and Seetrex does not verify it.

A result is stated only where the text or the examples of a page give it; nothing is stated about any other combination of values.

The contract file `bin/contract/attestation-contract-1.json` of this repository asks for the strict form of each value; the server also accepts some looser forms, which are not documented. The server refuses, for their shape, some values that file cannot express, including: a date, or the date part of a datetime, in the strict form that is no calendar day; an event form whose `lifecycle_status` is `in_progress` and that leaves out its `incident_ref`; the sha256 of an empty file as the `artifact_sha256` of `technical_documentation_report`.

Everything on these pages other than the quotations, the templates and the examples is Seetrex's wording, pending legal review. Quotations: Regulation (EU) 2024/2847, Official Journal text.

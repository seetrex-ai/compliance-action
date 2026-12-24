# Attestation form `cvd_disclosure_report`

This page is generated from the Seetrex sources; do not edit it by hand.

The form of category `cvd_disclosure_report` is read by the ruleset `cra-annex1p2-cvd-disclosure`.

Besides this form, the ruleset of this category reads no other document.

SATISFIED, AT_RISK and VIOLATED are results of the ruleset for the document; NO_VERDICT means that the ruleset gives no result for it; REFUSED means that the document is refused, for the reason shown, and no result is computed.

## The blank form

This is the template file of the category, byte for byte. Sent unchanged, it gives the result below.

```json
{
  "schema": "seetrex.attestation.v2",
  "category": "cvd_disclosure_report",
  "attested_via": "person",
  "payload": {
    "cvd_policy": {
      "in_place": false,
      "enforced": false,
      "publicly_available": false
    },
    "vulnerability_information_sharing": {
      "measures_in_place": false,
      "reporting_contact_address_provided": false
    },
    "fixed_vulnerability_disclosure": {
      "practice_in_place": false,
      "delay_exception_invoked": false,
      "content": {
        "description_included": false,
        "affected_product_identification": false,
        "impacts_included": false,
        "severity_included": false,
        "remediation_information": false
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
| `cvd_policy` | object | yes | Groups the declarations on the policy on coordinated vulnerability disclosure. | — | — | — |
| `cvd_policy.in_place` | boolean | yes | A policy on coordinated vulnerability disclosure has been put in place. | Annex I, Part II, point 5 | put in place and enforce a policy on coordinated vulnerability disclosure | — |
| `cvd_policy.enforced` | boolean | yes | The policy on coordinated vulnerability disclosure is enforced in practice. | Annex I, Part II, point 5 | put in place and enforce a policy on coordinated vulnerability disclosure | — |
| `cvd_policy.publicly_available` | boolean | yes | The policy on coordinated vulnerability disclosure is publicly available, and it is stated where it can be found. A document states this when it is that policy, published, or says where it is published; a policy on coordinated vulnerability disclosure says, beyond how to send a report, what happens to a report once it is received (for example, that it is acknowledged, or how it is assessed or fixed), and it need not also describe how disclosure is coordinated, whereas a document that gives only a contact or a channel for reporting vulnerabilities states the point of contact, not the policy. | Annex II, point 2 | where the manufacturer’s policy on coordinated vulnerability disclosure can be found | — |
| `vulnerability_information_sharing` | object | yes | Groups the declarations on the sharing of information about potential vulnerabilities. | — | — | — |
| `vulnerability_information_sharing.measures_in_place` | boolean | yes | Measures are in place to facilitate the sharing of information about potential vulnerabilities in the product and in the third-party components it contains. A document states this when one passage of it covers both the product and the third-party components it contains (for example, a passage on reporting vulnerabilities in the product that says vulnerabilities in those components can be reported too, that reports about them are passed on to their maintainers, or that reporters are directed to the maintainers of the affected component); a passage that covers only the product, such as a contact address for reporting vulnerabilities in it, or only the third-party components, does not state it. | Annex I, Part II, point 6 | take measures to facilitate the sharing of information about potential vulnerabilities in their product with digital elements as well as in third-party components contained in that product | — |
| `vulnerability_information_sharing.reporting_contact_address_provided` | boolean | yes | A contact address for reporting vulnerabilities discovered in the product is provided. | Annex I, Part II, point 6 | including by providing a contact address for the reporting of the vulnerabilities discovered in the product with digital elements | — |
| `fixed_vulnerability_disclosure` | object | yes | Groups the declarations on sharing and publicly disclosing information about fixed vulnerabilities. | — | — | — |
| `fixed_vulnerability_disclosure.practice_in_place` | boolean | yes | Once a security update is available, information about the fixed vulnerabilities is shared and publicly disclosed. A document states this when it says that information about vulnerabilities fixed in a released update is made public (for example in security advisories or release notes); keeping a vulnerability private until its fix is available, or until users have been able to apply it, is consistent with this, whereas a statement that fixed vulnerabilities stay private, are disclosed only to some recipients, or are disclosed only as the manufacturer selects some of them, does not state it. | Annex I, Part II, point 4 | once a security update has been made available, share and publicly disclose information about fixed vulnerabilities | — |
| `fixed_vulnerability_disclosure.delay_exception_invoked` | boolean | yes | The manufacturer delays making information about a fixed vulnerability public until users have had the possibility to apply the patch. | Annex I, Part II, point 4 | they may delay making public information regarding a fixed vulnerability until after users have been given the possibility to apply the relevant patch | — |
| `fixed_vulnerability_disclosure.content` | object | yes | Groups the declarations on what the published information about fixed vulnerabilities includes. | — | — | — |
| `fixed_vulnerability_disclosure.content.description_included` | boolean | yes | The published information includes a description of the vulnerabilities. | Annex I, Part II, point 4 | including a description of the vulnerabilities | — |
| `fixed_vulnerability_disclosure.content.affected_product_identification` | boolean | yes | The published information allows users to identify the affected product. | Annex I, Part II, point 4 | information allowing users to identify the product with digital elements affected | — |
| `fixed_vulnerability_disclosure.content.impacts_included` | boolean | yes | The published information includes the impacts of the vulnerabilities. | Annex I, Part II, point 4 | the impacts of the vulnerabilities | — |
| `fixed_vulnerability_disclosure.content.severity_included` | boolean | yes | The published information includes the severity of the vulnerabilities. | Annex I, Part II, point 4 | the impacts of the vulnerabilities, their severity | — |
| `fixed_vulnerability_disclosure.content.remediation_information` | boolean | yes | The published information is clear and accessible and helps users to remediate the vulnerabilities. | Annex I, Part II, point 4 | clear and accessible information helping users to remediate the vulnerabilities | — |

## The filled form

This is a `payload` object with every member present. Placed as the `payload` of the blank form, it gives the result below.

```json
{
  "cvd_policy": {
    "enforced": true,
    "in_place": true,
    "publicly_available": true
  },
  "fixed_vulnerability_disclosure": {
    "content": {
      "affected_product_identification": true,
      "description_included": true,
      "impacts_included": true,
      "remediation_information": true,
      "severity_included": true
    },
    "delay_exception_invoked": false,
    "practice_in_place": true
  },
  "vulnerability_information_sharing": {
    "measures_in_place": true,
    "reporting_contact_address_provided": true
  }
}
```

Result: SATISFIED.

## Examples

Each example starts from the filled form, sets each changed path to the value shown and leaves out each omitted path; nothing else changes.

| id | changed (path = value; ...) | omitted | result | reason |
|---|---|---|---|---|
| E1 | `cvd_policy.in_place` = `false` | — | VIOLATED | — |
| E2 | `cvd_policy.enforced` = `false` | — | VIOLATED | — |
| E3 | `cvd_policy.publicly_available` = `false` | — | AT_RISK | — |
| E4 | `vulnerability_information_sharing.measures_in_place` = `false` | — | VIOLATED | — |
| E5 | `vulnerability_information_sharing.reporting_contact_address_provided` = `false` | — | VIOLATED | — |
| E6 | `fixed_vulnerability_disclosure.practice_in_place` = `false` | — | VIOLATED | — |
| E7 | `fixed_vulnerability_disclosure.delay_exception_invoked` = `true` | — | SATISFIED | — |
| E8 | `fixed_vulnerability_disclosure.content.description_included` = `false` | — | VIOLATED | — |
| E9 | `fixed_vulnerability_disclosure.content.affected_product_identification` = `false` | — | VIOLATED | — |
| E10 | `fixed_vulnerability_disclosure.content.impacts_included` = `false` | — | VIOLATED | — |
| E11 | `fixed_vulnerability_disclosure.content.severity_included` = `false` | — | VIOLATED | — |
| E12 | `fixed_vulnerability_disclosure.content.remediation_information` = `false` | — | VIOLATED | — |
| E13 | `cvd_policy.in_place` = `false`; `cvd_policy.publicly_available` = `false` | — | VIOLATED | — |
| E14 | `fixed_vulnerability_disclosure.delay_exception_invoked` = `true`; `fixed_vulnerability_disclosure.practice_in_place` = `false` | — | VIOLATED | — |
| E15 | — | `cvd_policy.publicly_available` | REFUSED | `attestation_payload_shape_invalid` |
| E16 | `fixed_vulnerability_disclosure.delay_exception_invoked` = `null` | — | REFUSED | `attestation_payload_shape_invalid` |
| E17 | — | `cvd_policy` | REFUSED | `attestation_payload_shape_invalid` |
| E18 | — | `vulnerability_information_sharing` | REFUSED | `attestation_payload_shape_invalid` |
| E19 | — | `fixed_vulnerability_disclosure` | REFUSED | `attestation_payload_shape_invalid` |
| E20 | — | `fixed_vulnerability_disclosure.content` | REFUSED | `attestation_payload_shape_invalid` |

## Notices

These results are Seetrex's reading of what is declared in the form; they are not a conformity assessment, and Seetrex does not verify the declaration.

Publishing which declared values give which result shows how to obtain a result by declaring; that is inherent to a self-declaration. The declaration is the manufacturer's, and Seetrex does not verify it.

A result is stated only where the text or the examples of a page give it; nothing is stated about any other combination of values.

The contract file `bin/contract/attestation-contract-1.json` of this repository asks for the strict form of each value; the server also accepts some looser forms, which are not documented. The server refuses, for their shape, some values that file cannot express, including: a date, or the date part of a datetime, in the strict form that is no calendar day; an event form whose `lifecycle_status` is `in_progress` and that leaves out its `incident_ref`; the sha256 of an empty file as the `artifact_sha256` of `technical_documentation_report`.

Everything on these pages other than the quotations, the templates and the examples is Seetrex's wording, pending legal review. Quotations: Regulation (EU) 2024/2847, Official Journal text.

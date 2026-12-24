# Attestation form `manufacturer_governance_report`

This page is generated from the Seetrex sources; do not edit it by hand.

The form of category `manufacturer_governance_report` is read by the ruleset `cra-art13-lifecycle-governance`.

Besides this form, the ruleset of this category reads no other document.

SATISFIED, AT_RISK and VIOLATED are results of the ruleset for the document; NO_VERDICT means that the ruleset gives no result for it; REFUSED means that the document is refused, for the reason shown, and no result is computed.

## The blank form

This is the template file of the category, byte for byte. Sent unchanged, it gives the result below.

```json
{
  "schema": "seetrex.attestation.v2",
  "category": "manufacturer_governance_report",
  "attested_via": "person",
  "payload": {
    "systematic_documentation": {
      "cybersecurity_aspects_documented": false,
      "known_vulnerabilities_documented": false,
      "third_party_information_documented": false,
      "risk_assessment_update_applicable": false,
      "risk_assessment_updated": false
    },
    "continued_conformity": {
      "series_production_applicable": false,
      "procedures_in_place": false,
      "changes_taken_into_account": false
    },
    "user_information_retention": {
      "kept_at_disposal": false,
      "provided_online": false,
      "available_online": false
    },
    "end_of_support_date": {
      "specified_at_purchase": false,
      "on_product_applicable": false,
      "specified_on_product": false
    },
    "end_of_support_notification": {
      "technically_feasible": false,
      "support_period_ended": false,
      "designed": false,
      "displayed": false
    },
    "corrective_measures": {
      "non_conformity_known": false,
      "measures_taken_immediately": false
    },
    "market_surveillance": {
      "reasoned_request_received": false,
      "information_provided": false,
      "cooperation_requested": false,
      "cooperated": false
    },
    "cessation": {
      "cessation_taken_effect": false,
      "informed_before_effect": false
    },
    "latest_version_derogation": {
      "relied_on": false,
      "free_access_without_additional_costs": false
    },
    "public_archive": {
      "maintained": false,
      "unsupported_software_risks_informed": false
    }
  }
}
```

Result: VIOLATED.

## The fields

Each row is one member of the `payload` object; a path joins the names of nested members with a dot. In the column required, yes means that the member must be present and no means that it may be left out.

| path | type | required | asserts | provision | quote | note |
|---|---|---|---|---|---|---|
| `systematic_documentation` | object | yes | Groups the declarations on the systematic documentation of the relevant cybersecurity aspects of the product. | — | — | — |
| `systematic_documentation.cybersecurity_aspects_documented` | boolean | yes | Relevant cybersecurity aspects concerning the product are documented systematically. | Article 13(7) | The manufacturers shall systematically document, in a manner that is proportionate to the nature and the cybersecurity risks, relevant cybersecurity aspects concerning the products with digital elements | — |
| `systematic_documentation.known_vulnerabilities_documented` | boolean | yes | The vulnerabilities of which the manufacturer becomes aware are documented. | Article 13(7) | including vulnerabilities of which they become aware | — |
| `systematic_documentation.third_party_information_documented` | boolean | yes | Relevant information provided by third parties is documented. | Article 13(7) | any relevant information provided by third parties | — |
| `systematic_documentation.risk_assessment_update_applicable` | boolean | yes | Updating the cybersecurity risk assessment of the product is applicable. | Article 13(7) | and shall, where applicable, update the cybersecurity risk assessment of the products | — |
| `systematic_documentation.risk_assessment_updated` | boolean | yes | The cybersecurity risk assessment of the product has been updated. | Article 13(7) | and shall, where applicable, update the cybersecurity risk assessment of the products | — |
| `continued_conformity` | object | yes | Groups the declarations on the products of a series of production remaining in conformity. | — | — | — |
| `continued_conformity.series_production_applicable` | boolean | yes | The product is part of a series of production. | Article 13(14) | Manufacturers shall ensure that procedures are in place for products with digital elements that are part of a series of production to remain in conformity with this Regulation | — |
| `continued_conformity.procedures_in_place` | boolean | yes | Procedures are in place for the products of the series to remain in conformity. | Article 13(14) | Manufacturers shall ensure that procedures are in place for products with digital elements that are part of a series of production to remain in conformity with this Regulation | — |
| `continued_conformity.changes_taken_into_account` | boolean | yes | Changes in the development and production process or in the design or characteristics of the product are taken into account. | Article 13(14) | Manufacturers shall adequately take into account changes in the development and production process or in the design or characteristics of the product with digital elements | — |
| `user_information_retention` | object | yes | Groups the declarations on keeping the information and instructions to the user available. | — | — | — |
| `user_information_retention.kept_at_disposal` | boolean | yes | The information and instructions to the user are kept at the disposal of users and market surveillance authorities. | Article 13(18) | Manufacturers shall keep the information and instructions to the user set out in Annex II at the disposal of users and market surveillance authorities | — |
| `user_information_retention.provided_online` | boolean | yes | The information and instructions to the user are provided online. | Article 13(18) | Where such information and instructions are provided online | — |
| `user_information_retention.available_online` | boolean | yes | The information and instructions provided online are accessible, user-friendly and available online. | Article 13(18) | manufacturers shall ensure that they are accessible, user-friendly and available online | — |
| `end_of_support_date` | object | yes | Groups the declarations on specifying the end date of the support period. | — | — | — |
| `end_of_support_date.specified_at_purchase` | boolean | yes | The end date of the support period is clearly and understandably specified at the time of purchase. | Article 13(19), first subparagraph | is clearly and understandably specified at the time of purchase in an easily accessible manner | — |
| `end_of_support_date.on_product_applicable` | boolean | yes | Specifying the end date on the product, its packaging or by digital means is applicable. | Article 13(19), first subparagraph | where applicable, on the product with digital elements, its packaging or by digital means | — |
| `end_of_support_date.specified_on_product` | boolean | yes | The end date is specified on the product, its packaging or by digital means. | Article 13(19), first subparagraph | where applicable, on the product with digital elements, its packaging or by digital means | — |
| `end_of_support_notification` | object | yes | Groups the declarations on the notification that the product has reached the end of its support period. | — | — | — |
| `end_of_support_notification.technically_feasible` | boolean | yes | Displaying a notification to users that the product has reached the end of its support period is technically feasible. | Article 13(19), second subparagraph | Where technically feasible in light of the nature of the product with digital elements, manufacturers shall display a notification to users informing them that their product with digital elements has reached the end of its support period | — |
| `end_of_support_notification.support_period_ended` | boolean | yes | The product has reached the end of its support period. | Article 13(19), second subparagraph | has reached the end of its support period | — |
| `end_of_support_notification.designed` | boolean | yes | A notification informing users that the product has reached the end of its support period is designed into the product. | Article 13(19), second subparagraph | manufacturers shall display a notification to users informing them that their product with digital elements has reached the end of its support period | — |
| `end_of_support_notification.displayed` | boolean | yes | A notification is displayed to users informing them that their product has reached the end of its support period. | Article 13(19), second subparagraph | manufacturers shall display a notification to users informing them that their product with digital elements has reached the end of its support period | — |
| `corrective_measures` | object | yes | Groups the declarations on corrective measures for a known non-conformity. | — | — | — |
| `corrective_measures.non_conformity_known` | boolean | yes | The manufacturer knows or has reason to believe that the product or its processes are not in conformity with the essential cybersecurity requirements. | Article 13(21) | manufacturers who know or have reason to believe that the product with digital elements or the processes put in place by the manufacturer are not in conformity with the essential cybersecurity requirements set out in Annex I | — |
| `corrective_measures.measures_taken_immediately` | boolean | yes | The corrective measures necessary to bring the product or the processes into conformity, or to withdraw or recall the product, were taken immediately. | Article 13(21) | shall immediately take the corrective measures necessary to bring that product with digital elements or the manufacturer’s processes into conformity, or to withdraw or recall the product, as appropriate | — |
| `market_surveillance` | object | yes | Groups the declarations on requests and cooperation of a market surveillance authority. | — | — | — |
| `market_surveillance.reasoned_request_received` | boolean | yes | A reasoned request from a market surveillance authority has been received. | Article 13(22) | upon a reasoned request from a market surveillance authority | — |
| `market_surveillance.information_provided` | boolean | yes | The authority was provided with all the information and documentation necessary to demonstrate conformity. | Article 13(22) | with all the information and documentation, in paper or electronic form, necessary to demonstrate the conformity of the product with digital elements | — |
| `market_surveillance.cooperation_requested` | boolean | yes | The authority requested cooperation on measures taken to eliminate the cybersecurity risks posed by the product. | Article 13(22) | Manufacturers shall cooperate with that authority, at its request, on any measures taken to eliminate the cybersecurity risks posed by the product with digital elements | — |
| `market_surveillance.cooperated` | boolean | yes | The manufacturer cooperated with the authority on measures taken to eliminate the cybersecurity risks posed by the product. | Article 13(22) | Manufacturers shall cooperate with that authority, at its request, on any measures taken to eliminate the cybersecurity risks posed by the product with digital elements | — |
| `cessation` | object | yes | Groups the declarations on a cessation of the operations of the manufacturer. | — | — | — |
| `cessation.cessation_taken_effect` | boolean | yes | A cessation of the operations of the manufacturer that leaves it not able to comply with the Regulation has taken effect; the value false: it has not taken effect, including when the manufacturer does not cease its operations. | Article 13(23) | A manufacturer that ceases its operations and, as a result, is not able to comply with this Regulation | — |
| `cessation.informed_before_effect` | boolean | yes | The relevant market surveillance authorities were informed before the cessation of operations took effect. | Article 13(23) | shall inform, before the cessation of operations takes effect, the relevant market surveillance authorities | — |
| `latest_version_derogation` | object | yes | Groups the declarations on ensuring compliance only for the version last placed on the market. | — | — | — |
| `latest_version_derogation.relied_on` | boolean | yes | The manufacturer ensures compliance with that requirement only for the version of the software product it has last placed on the market. | Article 13(10) | that manufacturer may ensure compliance with the essential cybersecurity requirement set out in Part II, point (2), of Annex I only for the version that it has last placed on the market | — |
| `latest_version_derogation.free_access_without_additional_costs` | boolean | yes | Users of the versions previously placed on the market have access to the version last placed on the market free of charge and do not incur additional costs. | Article 13(10) | provided that the users of the versions that were previously placed on the market have access to the version last placed on the market free of charge and do not incur additional costs to adjust the hardware and software environment | — |
| `public_archive` | object | yes | Groups the declarations on public software archives of historical versions. | — | — | — |
| `public_archive.maintained` | boolean | yes | The manufacturer maintains public software archives that enhance user access to historical versions. | Article 13(11) | Manufacturers may maintain public software archives enhancing user access to historical versions | — |
| `public_archive.unsupported_software_risks_informed` | boolean | yes | Users are clearly informed, in an easily accessible manner, about the risks of using unsupported software. | Article 13(11) | users shall be clearly informed in an easily accessible manner about risks associated with using unsupported software | — |

## The filled form

This is a `payload` object with every member present. Placed as the `payload` of the blank form, it gives the result below.

```json
{
  "cessation": {
    "cessation_taken_effect": true,
    "informed_before_effect": true
  },
  "continued_conformity": {
    "changes_taken_into_account": true,
    "procedures_in_place": true,
    "series_production_applicable": true
  },
  "corrective_measures": {
    "measures_taken_immediately": true,
    "non_conformity_known": true
  },
  "end_of_support_date": {
    "on_product_applicable": true,
    "specified_at_purchase": true,
    "specified_on_product": true
  },
  "end_of_support_notification": {
    "designed": true,
    "displayed": true,
    "support_period_ended": false,
    "technically_feasible": true
  },
  "latest_version_derogation": {
    "free_access_without_additional_costs": true,
    "relied_on": true
  },
  "market_surveillance": {
    "cooperated": true,
    "cooperation_requested": true,
    "information_provided": true,
    "reasoned_request_received": true
  },
  "public_archive": {
    "maintained": true,
    "unsupported_software_risks_informed": true
  },
  "systematic_documentation": {
    "cybersecurity_aspects_documented": true,
    "known_vulnerabilities_documented": true,
    "risk_assessment_update_applicable": true,
    "risk_assessment_updated": true,
    "third_party_information_documented": true
  },
  "user_information_retention": {
    "available_online": true,
    "kept_at_disposal": true,
    "provided_online": true
  }
}
```

Result: SATISFIED.

## Examples

Each example starts from the filled form, sets each changed path to the value shown and leaves out each omitted path; nothing else changes.

| id | changed (path = value; ...) | omitted | result | reason |
|---|---|---|---|---|
| E1 | `systematic_documentation.cybersecurity_aspects_documented` = `false` | — | VIOLATED | — |
| E2 | `systematic_documentation.known_vulnerabilities_documented` = `false` | — | VIOLATED | — |
| E3 | `systematic_documentation.third_party_information_documented` = `false` | — | VIOLATED | — |
| E4 | `systematic_documentation.risk_assessment_update_applicable` = `false`; `systematic_documentation.risk_assessment_updated` = `false` | — | SATISFIED | — |
| E5 | `systematic_documentation.risk_assessment_updated` = `false` | — | VIOLATED | — |
| E6 | `continued_conformity.series_production_applicable` = `false`; `continued_conformity.procedures_in_place` = `false`; `continued_conformity.changes_taken_into_account` = `false` | — | SATISFIED | — |
| E7 | `continued_conformity.procedures_in_place` = `false` | — | VIOLATED | — |
| E8 | `continued_conformity.changes_taken_into_account` = `false` | — | VIOLATED | — |
| E9 | `user_information_retention.kept_at_disposal` = `false` | — | VIOLATED | — |
| E10 | `user_information_retention.provided_online` = `false`; `user_information_retention.available_online` = `false` | — | SATISFIED | — |
| E11 | `user_information_retention.available_online` = `false` | — | VIOLATED | — |
| E12 | `end_of_support_date.specified_at_purchase` = `false` | — | VIOLATED | — |
| E13 | `end_of_support_date.on_product_applicable` = `false`; `end_of_support_date.specified_on_product` = `false` | — | SATISFIED | — |
| E14 | `end_of_support_date.specified_on_product` = `false` | — | VIOLATED | — |
| E15 | `end_of_support_notification.technically_feasible` = `false`; `end_of_support_notification.designed` = `false` | — | SATISFIED | — |
| E16 | `end_of_support_notification.designed` = `false` | — | AT_RISK | — |
| E17 | `corrective_measures.non_conformity_known` = `false`; `corrective_measures.measures_taken_immediately` = `false` | — | SATISFIED | — |
| E18 | `corrective_measures.measures_taken_immediately` = `false` | — | VIOLATED | — |
| E19 | `market_surveillance.reasoned_request_received` = `false`; `market_surveillance.information_provided` = `false` | — | SATISFIED | — |
| E20 | `market_surveillance.information_provided` = `false` | — | VIOLATED | — |
| E21 | `market_surveillance.cooperation_requested` = `false`; `market_surveillance.cooperated` = `false` | — | SATISFIED | — |
| E22 | `market_surveillance.cooperated` = `false` | — | VIOLATED | — |
| E23 | `cessation.cessation_taken_effect` = `false`; `cessation.informed_before_effect` = `false` | — | SATISFIED | — |
| E24 | `cessation.informed_before_effect` = `false` | — | VIOLATED | — |
| E25 | `latest_version_derogation.relied_on` = `false`; `latest_version_derogation.free_access_without_additional_costs` = `false` | — | SATISFIED | — |
| E26 | `latest_version_derogation.free_access_without_additional_costs` = `false` | — | VIOLATED | — |
| E27 | `public_archive.maintained` = `false`; `public_archive.unsupported_software_risks_informed` = `false` | — | SATISFIED | — |
| E28 | `public_archive.unsupported_software_risks_informed` = `false` | — | VIOLATED | — |
| E29 | `end_of_support_notification.displayed` = `false` | — | SATISFIED | — |
| E30 | `end_of_support_notification.support_period_ended` = `true` | — | SATISFIED | — |
| E31 | `end_of_support_notification.support_period_ended` = `true`; `end_of_support_notification.designed` = `false` | — | SATISFIED | — |
| E32 | `end_of_support_notification.support_period_ended` = `true`; `end_of_support_notification.displayed` = `false` | — | VIOLATED | — |
| E33 | `end_of_support_notification.technically_feasible` = `false`; `end_of_support_notification.support_period_ended` = `true`; `end_of_support_notification.displayed` = `false` | — | SATISFIED | — |
| E34 | `continued_conformity.procedures_in_place` = `false`; `continued_conformity.changes_taken_into_account` = `false` | — | VIOLATED | — |
| E35 | — | `end_of_support_notification.displayed` | REFUSED | `attestation_payload_shape_invalid` |
| E36 | `cessation.cessation_taken_effect` = `null` | — | REFUSED | `attestation_payload_shape_invalid` |
| E37 | `public_archive.maintained` = `"no"` | — | REFUSED | `attestation_payload_shape_invalid` |
| E38 | — | `systematic_documentation` | REFUSED | `attestation_payload_shape_invalid` |
| E39 | — | `continued_conformity` | REFUSED | `attestation_payload_shape_invalid` |
| E40 | — | `user_information_retention` | REFUSED | `attestation_payload_shape_invalid` |
| E41 | — | `end_of_support_date` | REFUSED | `attestation_payload_shape_invalid` |
| E42 | — | `end_of_support_notification` | REFUSED | `attestation_payload_shape_invalid` |
| E43 | — | `corrective_measures` | REFUSED | `attestation_payload_shape_invalid` |
| E44 | — | `market_surveillance` | REFUSED | `attestation_payload_shape_invalid` |
| E45 | — | `cessation` | REFUSED | `attestation_payload_shape_invalid` |
| E46 | — | `latest_version_derogation` | REFUSED | `attestation_payload_shape_invalid` |
| E47 | — | `public_archive` | REFUSED | `attestation_payload_shape_invalid` |

## Notices

These results are Seetrex's reading of what is declared in the form; they are not a conformity assessment, and Seetrex does not verify the declaration.

Publishing which declared values give which result shows how to obtain a result by declaring; that is inherent to a self-declaration. The declaration is the manufacturer's, and Seetrex does not verify it.

A result is stated only where the text or the examples of a page give it; nothing is stated about any other combination of values.

The contract file `bin/contract/attestation-contract-1.json` of this repository asks for the strict form of each value; the server also accepts some looser forms, which are not documented. The server refuses, for their shape, some values that file cannot express, including: a date, or the date part of a datetime, in the strict form that is no calendar day; an event form whose `lifecycle_status` is `in_progress` and that leaves out its `incident_ref`; the sha256 of an empty file as the `artifact_sha256` of `technical_documentation_report`.

Everything on these pages other than the quotations, the templates and the examples is Seetrex's wording, pending legal review. Quotations: Regulation (EU) 2024/2847, Official Journal text.

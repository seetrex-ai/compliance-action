# Attestation form `technical_documentation_report`

This page is generated from the Seetrex sources; do not edit it by hand.

The form of category `technical_documentation_report` is read by the ruleset `cra-art13-technical-documentation`.

Besides this form, the ruleset of this category reads no other document.

SATISFIED, AT_RISK and VIOLATED are results of the ruleset for the document; NO_VERDICT means that the ruleset gives no result for it; REFUSED means that the document is refused, for the reason shown, and no result is computed.

Answer for the technical documentation as it is today, and do not declare as true what is not yet so. While it contains no copy of the EU declaration of conformity, for example because the conformity assessment is not finished or the declaration is not signed, the true answer to `annex_vii.eu_declaration_of_conformity_copy` is `false`, and that answer gives the result VIOLATED (example E11). You can send the form with the true answers or leave it out until they change; the choice is yours. If you send it, its result stays in the record, also after a later form takes its place.

While no form of this category has been recorded for your repository, the obligation that reads it has the status `not_documented`. That status is not a result: it says that there is no form to evaluate. Leaving the file out does not withdraw a form that was recorded earlier: that form stays in force; if it no longer describes the product, send a new one.

One check of this form depends on dates: that the documentation was drawn up in time. When `temporal_application` declares that the product was placed on the market before 11 December 2027 and has had no substantial modification from that date, this check does not count. Every other check still counts: for such a product, a missing copy of the EU declaration of conformity still gives VIOLATED. When it declares that such a product has had a substantial modification from that date, the check reads `documentation_drawn_up_before_it` (examples E20 and E21). In every other case it reads `drawn_up_before_placing`, for example when `temporal_application` is left out (example E23). If the product has not been placed on the market yet, leave `temporal_application` out until it has been; do not write a planned date: this form does not refuse a date in the future, and the result is computed as if the product had been placed on the market on that date. This describes how Seetrex computes the result; it is not an exemption from the Regulation, and it does not say whether the Regulation applies to your product.

## The blank form

This is the template file of the category, byte for byte. Sent unchanged, it gives the result below.

```json
{
  "schema": "seetrex.attestation.v2",
  "category": "technical_documentation_report",
  "attested_via": "person",
  "payload": {
    "drawn_up_before_placing": false,
    "annex_vii": {
      "general_description": {
        "intended_purpose": false,
        "software_versions": false,
        "hardware_product": false,
        "hardware_photographs_or_illustrations": false,
        "user_information_and_instructions": false
      },
      "design_development_production": {
        "design_and_development_information": false,
        "vulnerability_handling_processes": false,
        "production_and_monitoring_processes": false
      },
      "standards_or_solutions_listed": false,
      "test_reports": false,
      "eu_declaration_of_conformity_copy": false,
      "sbom_requested_by_market_surveillance": false,
      "sbom_provided_on_request": false
    },
    "cybersecurity_risk_assessment_included": false,
    "support_period_information_included": false,
    "non_applicable_requirements": {
      "declared": false,
      "justification_included": false
    },
    "retention_10y_at_disposal": false,
    "artifact_sha256": null
  }
}
```

Result: VIOLATED.

## The fields

Each row is one member of the `payload` object; a path joins the names of nested members with a dot. In the column required, yes means that the member must be present and no means that it may be left out.

| path | type | required | asserts | provision | quote | note |
|---|---|---|---|---|---|---|
| `drawn_up_before_placing` | boolean | yes | The technical documentation was drawn up before the product was placed on the market. | Article 31(2) | The technical documentation shall be drawn up before the product with digital elements is placed on the market | — |
| `annex_vii` | object | yes | Groups the declarations on the content of the technical documentation. | — | — | — |
| `annex_vii.general_description` | object | yes | Groups the declarations on the general description of the product. | — | — | — |
| `annex_vii.general_description.intended_purpose` | boolean | yes | The general description of the product gives its intended purpose. | Annex VII, point 1 | a general description of the product with digital elements, including: (a) its intended purpose | — |
| `annex_vii.general_description.software_versions` | boolean | yes | The general description gives the versions of software affecting compliance with essential cybersecurity requirements. | Annex VII, point 1(b) | versions of software affecting compliance with essential cybersecurity requirements | — |
| `annex_vii.general_description.hardware_product` | boolean | yes | The product with digital elements is a hardware product. | Annex VII, point 1(c) | where the product with digital elements is a hardware product | — |
| `annex_vii.general_description.hardware_photographs_or_illustrations` | boolean | yes | The general description contains photographs or illustrations showing external features, marking and internal layout. | Annex VII, point 1(c) | photographs or illustrations showing external features, marking and internal layout | — |
| `annex_vii.general_description.user_information_and_instructions` | boolean | yes | The general description contains the user information and instructions set out in Annex II. | Annex VII, point 1(d) | user information and instructions as set out in Annex II | — |
| `annex_vii.design_development_production` | object | yes | Groups the declarations on the description of the design, development and production of the product and of the vulnerability handling processes. | — | — | — |
| `annex_vii.design_development_production.design_and_development_information` | boolean | yes | The documentation contains the necessary information on the design and development of the product. | Annex VII, point 2(a) | necessary information on the design and development of the product with digital elements | — |
| `annex_vii.design_development_production.vulnerability_handling_processes` | boolean | yes | The documentation contains the necessary information and specifications of the vulnerability handling processes put in place by the manufacturer. | Annex VII, point 2(b) | necessary information and specifications of the vulnerability handling processes put in place by the manufacturer | — |
| `annex_vii.design_development_production.production_and_monitoring_processes` | boolean | yes | The documentation contains the necessary information and specifications of the production and monitoring processes and of their validation. | Annex VII, point 2(c) | necessary information and specifications of the production and monitoring processes of the product with digital elements and the validation of those processes | — |
| `annex_vii.standards_or_solutions_listed` | boolean | yes | The documentation lists the harmonised standards, common specifications or certification schemes applied, or describes the solutions adopted. | Annex VII, point 5 | a list of the harmonised standards applied in full or in part | — |
| `annex_vii.test_reports` | boolean | yes | The documentation contains reports of the tests carried out to verify conformity. | Annex VII, point 6 | reports of the tests carried out to verify the conformity of the product with digital elements | — |
| `annex_vii.eu_declaration_of_conformity_copy` | boolean | yes | The documentation contains a copy of the EU declaration of conformity. | Annex VII, point 7 | a copy of the EU declaration of conformity | — |
| `annex_vii.sbom_requested_by_market_surveillance` | boolean | yes | A market surveillance authority has made a reasoned request for the software bill of materials. | Annex VII, point 8 | where applicable, the software bill of materials, further to a reasoned request from a market surveillance authority | — |
| `annex_vii.sbom_provided_on_request` | boolean | yes | The software bill of materials is provided further to that request. | Annex VII, point 8 | where applicable, the software bill of materials, further to a reasoned request from a market surveillance authority | — |
| `cybersecurity_risk_assessment_included` | boolean | yes | The cybersecurity risk assessment is included in the technical documentation. | Article 13(4) | the manufacturer shall include the cybersecurity risk assessment referred to in paragraph 3 of this Article in the technical documentation | — |
| `support_period_information_included` | boolean | yes | The information taken into account to determine the support period is included in the technical documentation. | Article 13(8), fifth subparagraph | Manufacturers shall include the information that was taken into account to determine the support period of a product with digital elements in the technical documentation as set out in Annex VII | — |
| `non_applicable_requirements` | object | yes | Groups the declarations on essential cybersecurity requirements declared not applicable. | — | — | — |
| `non_applicable_requirements.declared` | boolean | yes | Certain essential cybersecurity requirements are declared not applicable to the product. | Article 13(4) | Where certain essential cybersecurity requirements are not applicable to the product with digital elements | — |
| `non_applicable_requirements.justification_included` | boolean | yes | A clear justification is included for the requirements declared not applicable. | Article 13(4) | Where certain essential cybersecurity requirements are not applicable to the product with digital elements, the manufacturer shall include a clear justification to that effect in that technical documentation | — |
| `retention_10y_at_disposal` | boolean | yes | The technical documentation and the EU declaration of conformity are kept at the disposal of the market surveillance authorities for at least 10 years after the product is placed on the market or for the support period, whichever is longer. | Article 13(13) | Manufacturers shall keep the technical documentation and the EU declaration of conformity at the disposal of the market surveillance authorities for at least 10 years after the product with digital elements has been placed on the market or for the support period, whichever is longer | — |
| `artifact_sha256` | sha256_or_null | yes | The digest of the technical documentation, written in lowercase hexadecimal, or null when no digest is given. | Article 31(1) | The technical documentation shall contain all relevant data or details of the means used by the manufacturer | — |
| `temporal_application` | object or null | no | Groups the declarations on when the product was placed on the market and on a substantial modification of it. | — | — | — |
| `temporal_application.product_placed_on_market_at` | date | yes | The date on which the product with digital elements was placed on the market. | Article 69(2) | Products with digital elements that have been placed on the market before 11 December 2027 | — |
| `temporal_application.substantial_modification_from_application_date` | object | yes | Groups the declarations on a substantial modification of the product. | — | — | — |
| `temporal_application.substantial_modification_from_application_date.occurred` | boolean | yes | From the date of application of the Regulation, the product with digital elements is subject to a substantial modification. | Article 69(2) | Products with digital elements that have been placed on the market before 11 December 2027 shall be subject to the requirements set out in this Regulation only if, from that date, those products are subject to a substantial modification | — |
| `temporal_application.substantial_modification_from_application_date.documentation_drawn_up_before_it` | boolean | yes | The technical documentation was drawn up before that substantial modification. | — | — | — |

## The filled form

This is a `payload` object with every member present. Placed as the `payload` of the blank form, it gives the result below.

```json
{
  "annex_vii": {
    "design_development_production": {
      "design_and_development_information": true,
      "production_and_monitoring_processes": true,
      "vulnerability_handling_processes": true
    },
    "eu_declaration_of_conformity_copy": true,
    "general_description": {
      "hardware_photographs_or_illustrations": true,
      "hardware_product": true,
      "intended_purpose": true,
      "software_versions": true,
      "user_information_and_instructions": true
    },
    "sbom_provided_on_request": true,
    "sbom_requested_by_market_surveillance": true,
    "standards_or_solutions_listed": true,
    "test_reports": true
  },
  "artifact_sha256": "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
  "cybersecurity_risk_assessment_included": true,
  "drawn_up_before_placing": true,
  "non_applicable_requirements": {
    "declared": true,
    "justification_included": true
  },
  "retention_10y_at_disposal": true,
  "support_period_information_included": true,
  "temporal_application": {
    "product_placed_on_market_at": "2026-06-01",
    "substantial_modification_from_application_date": {
      "documentation_drawn_up_before_it": true,
      "occurred": true
    }
  }
}
```

Result: SATISFIED.

## Examples

Each example starts from the filled form, sets each changed path to the value shown and leaves out each omitted path; nothing else changes.

| id | changed (path = value; ...) | omitted | result | reason |
|---|---|---|---|---|
| E1 | `annex_vii.general_description.intended_purpose` = `false` | — | VIOLATED | — |
| E2 | `annex_vii.general_description.software_versions` = `false` | — | VIOLATED | — |
| E3 | `annex_vii.general_description.hardware_product` = `false`; `annex_vii.general_description.hardware_photographs_or_illustrations` = `false` | — | SATISFIED | — |
| E4 | `annex_vii.general_description.hardware_photographs_or_illustrations` = `false` | — | VIOLATED | — |
| E5 | `annex_vii.general_description.user_information_and_instructions` = `false` | — | VIOLATED | — |
| E6 | `annex_vii.design_development_production.design_and_development_information` = `false` | — | VIOLATED | — |
| E7 | `annex_vii.design_development_production.vulnerability_handling_processes` = `false` | — | VIOLATED | — |
| E8 | `annex_vii.design_development_production.production_and_monitoring_processes` = `false` | — | VIOLATED | — |
| E9 | `annex_vii.standards_or_solutions_listed` = `false` | — | VIOLATED | — |
| E10 | `annex_vii.test_reports` = `false` | — | VIOLATED | — |
| E11 | `annex_vii.eu_declaration_of_conformity_copy` = `false` | — | VIOLATED | — |
| E12 | `annex_vii.sbom_requested_by_market_surveillance` = `false`; `annex_vii.sbom_provided_on_request` = `false` | — | SATISFIED | — |
| E13 | `annex_vii.sbom_provided_on_request` = `false` | — | VIOLATED | — |
| E14 | `cybersecurity_risk_assessment_included` = `false` | — | VIOLATED | — |
| E15 | `support_period_information_included` = `false` | — | VIOLATED | — |
| E16 | `non_applicable_requirements.declared` = `false`; `non_applicable_requirements.justification_included` = `false` | — | SATISFIED | — |
| E17 | `non_applicable_requirements.justification_included` = `false` | — | VIOLATED | — |
| E18 | `retention_10y_at_disposal` = `false` | — | VIOLATED | — |
| E19 | `temporal_application.substantial_modification_from_application_date.occurred` = `false`; `temporal_application.substantial_modification_from_application_date.documentation_drawn_up_before_it` = `false` | — | SATISFIED | — |
| E20 | `temporal_application.substantial_modification_from_application_date.documentation_drawn_up_before_it` = `false` | — | VIOLATED | — |
| E21 | `drawn_up_before_placing` = `false` | — | SATISFIED | — |
| E22 | — | `temporal_application` | SATISFIED | — |
| E23 | `drawn_up_before_placing` = `false` | `temporal_application` | VIOLATED | — |
| E24 | `temporal_application` = `null` | — | SATISFIED | — |
| E25 | `drawn_up_before_placing` = `false`; `temporal_application` = `null` | — | VIOLATED | — |
| E26 | `temporal_application.product_placed_on_market_at` = `"2020-01-01"` | — | SATISFIED | — |
| E27 | `temporal_application.product_placed_on_market_at` = `"2026-6-1"` | — | REFUSED | `attestation_payload_shape_invalid` |
| E28 | `temporal_application.product_placed_on_market_at` = `"2026-06-01T00:00:00Z"` | — | REFUSED | `attestation_payload_shape_invalid` |
| E29 | — | `temporal_application.substantial_modification_from_application_date` | REFUSED | `attestation_payload_shape_invalid` |
| E30 | `artifact_sha256` = `null` | — | AT_RISK | — |
| E31 | `artifact_sha256` = `"0123456789ABCDEF0123456789ABCDEF0123456789ABCDEF0123456789ABCDEF"` | — | REFUSED | `attestation_payload_shape_invalid` |
| E32 | `artifact_sha256` = `"e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"` | — | REFUSED | `attestation_payload_shape_invalid` |
| E33 | — | `artifact_sha256` | REFUSED | `attestation_payload_shape_invalid` |
| E34 | `retention_10y_at_disposal` = `null` | — | REFUSED | `attestation_payload_shape_invalid` |
| E35 | — | `annex_vii.test_reports` | REFUSED | `attestation_payload_shape_invalid` |
| E36 | — | `annex_vii` | REFUSED | `attestation_payload_shape_invalid` |
| E37 | — | `annex_vii.general_description` | REFUSED | `attestation_payload_shape_invalid` |
| E38 | — | `annex_vii.design_development_production` | REFUSED | `attestation_payload_shape_invalid` |
| E39 | — | `non_applicable_requirements` | REFUSED | `attestation_payload_shape_invalid` |

## Notices

These results are Seetrex's reading of what is declared in the form; they are not a conformity assessment, and Seetrex does not verify the declaration.

Publishing which declared values give which result shows how to obtain a result by declaring; that is inherent to a self-declaration. The declaration is the manufacturer's, and Seetrex does not verify it.

A result is stated only where the text or the examples of a page give it; nothing is stated about any other combination of values.

The contract file `bin/contract/attestation-contract-1.json` of this repository asks for the strict form of each value; the server also accepts some looser forms, which are not documented. The server refuses, for their shape, some values that file cannot express, including: a date, or the date part of a datetime, in the strict form that is no calendar day; an event form whose `lifecycle_status` is `in_progress` and that leaves out its `incident_ref`; the sha256 of an empty file as the `artifact_sha256` of `technical_documentation_report`.

Everything on these pages other than the quotations, the templates and the examples is Seetrex's wording, pending legal review. Quotations: Regulation (EU) 2024/2847, Official Journal text.

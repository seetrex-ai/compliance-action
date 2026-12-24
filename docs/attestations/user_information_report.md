# Attestation form `user_information_report`

This page is generated from the Seetrex sources; do not edit it by hand.

The form of category `user_information_report` is read by the ruleset `cra-annex2-user-information`.

Besides this form, the ruleset of this category reads no other document.

SATISFIED, AT_RISK and VIOLATED are results of the ruleset for the document; NO_VERDICT means that the ruleset gives no result for it; REFUSED means that the document is refused, for the reason shown, and no result is computed.

Seetrex gives no criterion for when an internet address of the EU declaration of conformity is applicable: you decide the answer to `conformity_and_support.doc_address_applicable`. With `false`, the address does not count (example E7). With `true` and no address provided, the result is VIOLATED (example E8). The form `conformity_declaration_report` asks the same in `doc_internet_address_applicable`, and there `true` without a published address gives AT_RISK, unless another answer gives VIOLATED. Give the same answer in both forms: Seetrex does not compare them.

## The blank form

This is the template file of the category, byte for byte. Sent unchanged, it gives the result below.

```json
{
  "schema": "seetrex.attestation.v2",
  "category": "user_information_report",
  "attested_via": "person",
  "payload": {
    "manufacturer_identification": {
      "identity_and_contact_provided": false,
      "product_unique_identification": false
    },
    "security_information": {
      "vulnerability_contact_point": false,
      "cvd_policy_location_published": false,
      "intended_purpose_and_security_properties": false,
      "foreseeable_misuse_risks_documented": false
    },
    "conformity_and_support": {
      "doc_address_applicable": false,
      "doc_internet_address_provided": false,
      "support_type_and_end_date_published": false,
      "support_period_consistent_with_policy": false
    },
    "user_instructions": {
      "commissioning_secure_use": false,
      "security_impact_of_changes": false,
      "update_installation": false,
      "secure_decommissioning_data_removal": false,
      "auto_update_optout_instructions": false,
      "integration_applicable": false,
      "integrator_information_provided": false,
      "sbom_disclosure_decided": false,
      "sbom_location_provided": false
    }
  }
}
```

Result: VIOLATED.

## The fields

Each row is one member of the `payload` object; a path joins the names of nested members with a dot. In the column required, yes means that the member must be present and no means that it may be left out.

| path | type | required | asserts | provision | quote | note |
|---|---|---|---|---|---|---|
| `manufacturer_identification` | object | yes | Groups the declarations on the identification of the manufacturer and of the product given to the user. | — | — | — |
| `manufacturer_identification.identity_and_contact_provided` | boolean | yes | The user is given the name, registered trade name or trademark of the manufacturer, and at least one way to contact it: its postal address, an email address or another digital contact. | Annex II, point 1 | the name, registered trade name or registered trademark of the manufacturer, and the postal address, the email address or other digital contact | — |
| `manufacturer_identification.product_unique_identification` | boolean | yes | The user is given the name, type and any further information that uniquely identifies the product. | Annex II, point 3 | name and type and any additional information enabling the unique identification of the product with digital elements | — |
| `security_information` | object | yes | Groups the declarations on the security information given to the user. | — | — | — |
| `security_information.vulnerability_contact_point` | boolean | yes | The user is given a single point of contact where information about vulnerabilities of the product can be reported and received. | Annex II, point 2 | the single point of contact where information about vulnerabilities of the product with digital elements can be reported and received | — |
| `security_information.cvd_policy_location_published` | boolean | yes | The user is told where the policy on coordinated vulnerability disclosure can be found. A document states this when it is that policy, published, or says where it is published; a policy on coordinated vulnerability disclosure says, beyond how to send a report, what happens to a report once it is received (for example, that it is acknowledged, or how it is assessed or fixed), and it need not also describe how disclosure is coordinated, whereas a document that gives only a contact or a channel for reporting vulnerabilities states the point of contact, not the policy. | Annex II, point 2 | where the manufacturer’s policy on coordinated vulnerability disclosure can be found | — |
| `security_information.intended_purpose_and_security_properties` | boolean | yes | The user is given the intended purpose of the product, the security environment, the essential functionalities and information about the security properties. | Annex II, point 4 | the intended purpose of the product with digital elements, including the security environment provided by the manufacturer, as well as the product’s essential functionalities and information about the security properties | — |
| `security_information.foreseeable_misuse_risks_documented` | boolean | yes | The user is told of known or foreseeable circumstances of use or misuse that may lead to significant cybersecurity risks. | Annex II, point 5 | any known or foreseeable circumstance, related to the use of the product with digital elements in accordance with its intended purpose or under conditions of reasonably foreseeable misuse, which may lead to significant cybersecurity risks | — |
| `conformity_and_support` | object | yes | Groups the declarations on the EU declaration of conformity address and on the support period given to the user. | — | — | — |
| `conformity_and_support.doc_address_applicable` | boolean | yes | Giving an internet address for the EU declaration of conformity is applicable to the product. | Annex II, point 6 | where applicable, the internet address at which the EU declaration of conformity can be accessed | — |
| `conformity_and_support.doc_internet_address_provided` | boolean | yes | The user is given the internet address at which the EU declaration of conformity can be accessed. | Annex II, point 6 | where applicable, the internet address at which the EU declaration of conformity can be accessed | — |
| `conformity_and_support.support_type_and_end_date_published` | boolean | yes | The user is told the type of technical security support offered and the end date of the support period. A document states this when it names both the kind of security support (for example, security updates for supported versions) and when that support ends, either as a date or as a rule that gives the end date of each version (for example, a fixed period after its release); a support period whose end depends on an undated event, such as a future release, gives no end date, and a document that only says where the end date can be found does not state it. | Annex II, point 7 | the type of technical security support offered by the manufacturer and the end-date of the support period during which users can expect vulnerabilities to be handled and to receive security updates | — |
| `conformity_and_support.support_period_consistent_with_policy` | boolean | yes | The end date of the support period published to the user is the end date stated in the security updates policy. | Annex II, point 7 | the end-date of the support period during which users can expect vulnerabilities to be handled and to receive security updates | — |
| `user_instructions` | object | yes | Groups the declarations on the detailed instructions given to the user. | — | — | — |
| `user_instructions.commissioning_secure_use` | boolean | yes | The user is given the measures needed during initial commissioning and throughout the lifetime of the product for its secure use. | Annex II, point 8(a) | the necessary measures during initial commissioning and throughout the lifetime of the product with digital elements to ensure its secure use | — |
| `user_instructions.security_impact_of_changes` | boolean | yes | The user is told how changes to the product can affect the security of data. | Annex II, point 8(b) | how changes to the product with digital elements can affect the security of data | — |
| `user_instructions.update_installation` | boolean | yes | The user is told how security-relevant updates can be installed. | Annex II, point 8(c) | how security-relevant updates can be installed | — |
| `user_instructions.secure_decommissioning_data_removal` | boolean | yes | The user is told how to decommission the product securely and how user data can be securely removed. | Annex II, point 8(d) | the secure decommissioning of the product with digital elements, including information on how user data can be securely removed | — |
| `user_instructions.auto_update_optout_instructions` | boolean | yes | The user is told how to turn off the default setting that enables the automatic installation of security updates. | Annex II, point 8(e) | how the default setting enabling the automatic installation of security updates, as required by Part I, point (2)(c), of Annex I, can be turned off | — |
| `user_instructions.integration_applicable` | boolean | yes | The product is intended for integration into other products with digital elements. | Annex II, point 8(f) | where the product with digital elements is intended for integration into other products with digital elements | — |
| `user_instructions.integrator_information_provided` | boolean | yes | The integrator is given the information needed to meet the essential cybersecurity requirements of Annex I and the documentation requirements of Annex VII. | Annex II, point 8(f) | the information necessary for the integrator to comply with the essential cybersecurity requirements set out in Annex I and the documentation requirements set out in Annex VII | — |
| `user_instructions.sbom_disclosure_decided` | boolean | yes | The manufacturer has decided to make the software bill of materials available to the user. | Annex II, point 9 | If the manufacturer decides to make available the software bill of materials to the user | — |
| `user_instructions.sbom_location_provided` | boolean | yes | The user is told where the software bill of materials can be accessed. | Annex II, point 9 | information on where the software bill of materials can be accessed | — |

## The filled form

This is a `payload` object with every member present. Placed as the `payload` of the blank form, it gives the result below.

```json
{
  "conformity_and_support": {
    "doc_address_applicable": true,
    "doc_internet_address_provided": true,
    "support_period_consistent_with_policy": true,
    "support_type_and_end_date_published": true
  },
  "manufacturer_identification": {
    "identity_and_contact_provided": true,
    "product_unique_identification": true
  },
  "security_information": {
    "cvd_policy_location_published": true,
    "foreseeable_misuse_risks_documented": true,
    "intended_purpose_and_security_properties": true,
    "vulnerability_contact_point": true
  },
  "user_instructions": {
    "auto_update_optout_instructions": true,
    "commissioning_secure_use": true,
    "integration_applicable": true,
    "integrator_information_provided": true,
    "sbom_disclosure_decided": true,
    "sbom_location_provided": true,
    "secure_decommissioning_data_removal": true,
    "security_impact_of_changes": true,
    "update_installation": true
  }
}
```

Result: SATISFIED.

## Examples

Each example starts from the filled form, sets each changed path to the value shown and leaves out each omitted path; nothing else changes.

| id | changed (path = value; ...) | omitted | result | reason |
|---|---|---|---|---|
| E1 | `manufacturer_identification.identity_and_contact_provided` = `false` | — | VIOLATED | — |
| E2 | `manufacturer_identification.product_unique_identification` = `false` | — | VIOLATED | — |
| E3 | `security_information.vulnerability_contact_point` = `false` | — | VIOLATED | — |
| E4 | `security_information.cvd_policy_location_published` = `false` | — | VIOLATED | — |
| E5 | `security_information.intended_purpose_and_security_properties` = `false` | — | VIOLATED | — |
| E6 | `security_information.foreseeable_misuse_risks_documented` = `false` | — | VIOLATED | — |
| E7 | `conformity_and_support.doc_address_applicable` = `false`; `conformity_and_support.doc_internet_address_provided` = `false` | — | SATISFIED | — |
| E8 | `conformity_and_support.doc_internet_address_provided` = `false` | — | VIOLATED | — |
| E9 | `conformity_and_support.support_type_and_end_date_published` = `false` | — | VIOLATED | — |
| E10 | `conformity_and_support.support_period_consistent_with_policy` = `false` | — | AT_RISK | — |
| E11 | `user_instructions.commissioning_secure_use` = `false` | — | VIOLATED | — |
| E12 | `user_instructions.security_impact_of_changes` = `false` | — | VIOLATED | — |
| E13 | `user_instructions.update_installation` = `false` | — | VIOLATED | — |
| E14 | `user_instructions.secure_decommissioning_data_removal` = `false` | — | VIOLATED | — |
| E15 | `user_instructions.auto_update_optout_instructions` = `false` | — | VIOLATED | — |
| E16 | `user_instructions.integration_applicable` = `false`; `user_instructions.integrator_information_provided` = `false` | — | SATISFIED | — |
| E17 | `user_instructions.integrator_information_provided` = `false` | — | VIOLATED | — |
| E18 | `user_instructions.sbom_disclosure_decided` = `false`; `user_instructions.sbom_location_provided` = `false` | — | SATISFIED | — |
| E19 | `user_instructions.sbom_location_provided` = `false` | — | VIOLATED | — |
| E20 | `conformity_and_support.support_type_and_end_date_published` = `false`; `conformity_and_support.support_period_consistent_with_policy` = `false` | — | VIOLATED | — |
| E21 | — | `user_instructions.sbom_location_provided` | REFUSED | `attestation_payload_shape_invalid` |
| E22 | `security_information.vulnerability_contact_point` = `null` | — | REFUSED | `attestation_payload_shape_invalid` |
| E23 | — | `manufacturer_identification` | REFUSED | `attestation_payload_shape_invalid` |
| E24 | — | `security_information` | REFUSED | `attestation_payload_shape_invalid` |
| E25 | — | `conformity_and_support` | REFUSED | `attestation_payload_shape_invalid` |
| E26 | — | `user_instructions` | REFUSED | `attestation_payload_shape_invalid` |

## Notices

These results are Seetrex's reading of what is declared in the form; they are not a conformity assessment, and Seetrex does not verify the declaration.

Publishing which declared values give which result shows how to obtain a result by declaring; that is inherent to a self-declaration. The declaration is the manufacturer's, and Seetrex does not verify it.

A result is stated only where the text or the examples of a page give it; nothing is stated about any other combination of values.

The contract file `bin/contract/attestation-contract-1.json` of this repository asks for the strict form of each value; the server also accepts some looser forms, which are not documented. The server refuses, for their shape, some values that file cannot express, including: a date, or the date part of a datetime, in the strict form that is no calendar day; an event form whose `lifecycle_status` is `in_progress` and that leaves out its `incident_ref`; the sha256 of an empty file as the `artifact_sha256` of `technical_documentation_report`.

Everything on these pages other than the quotations, the templates and the examples is Seetrex's wording, pending legal review. Quotations: Regulation (EU) 2024/2847, Official Journal text.

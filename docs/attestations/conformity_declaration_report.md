# Attestation form `conformity_declaration_report`

This page is generated from the Seetrex sources; do not edit it by hand.

The form of category `conformity_declaration_report` is read by the ruleset `cra-art13-conformity-declaration`.

Besides this form, the ruleset of this category reads no other document.

SATISFIED, AT_RISK and VIOLATED are results of the ruleset for the document; NO_VERDICT means that the ruleset gives no result for it; REFUSED means that the document is refused, for the reason shown, and no result is computed.

Answer for the product as it is today, and do not declare as true what is not yet so. While the conformity assessment is not finished, or the EU declaration of conformity is not drawn up or not signed, the true answer to `assessment_carried_out`, `doc_drawn_up` or `annex_v.signed_place_date_name_function` is `false`, and any one of these `false` answers gives the result VIOLATED (examples E14, E15 and E24). Signing the declaration alone may not change that result: other answers may still be `false` or `none`, and such an answer can also give VIOLATED (examples E25 and E26). You can send the form with the true answers or leave it out until they change; the choice is yours. If you send it, its result stays in the record, also after a later form takes its place.

While no form of this category has been recorded for your repository, the obligation that reads it has the status `not_documented`. That status is not a result: it says that there is no form to evaluate. Leaving the file out does not withdraw a form that was recorded earlier: that form stays in force; if it no longer describes the product, send a new one.

`product_class` decides, in some cases together with other members, which values of `procedure` pass the check of the conformity assessment procedure. Check Annexes III and IV of Regulation (EU) 2024/2847 before you answer it: Seetrex does not check the class, and a class that is too low can hide a VIOLATED result. For example, for a product that is not free and open-source software, with the procedure `internal_control`, the class `default` gives SATISFIED (example E5), and the classes `important_ii` and `critical` give VIOLATED (examples E7 and E4).

Seetrex gives no criterion for when an internet address of the EU declaration of conformity is applicable: you decide the answer to `doc_internet_address_applicable`. With `false`, `doc_internet_address_published` does not count (example E30). With `true` and no address published, the result is AT_RISK, unless another answer gives VIOLATED (example E31). The internet address that a simplified EU declaration of conformity must contain is asked apart, in `doc_provided_with_product.simplified_contains_exact_internet_address`: when the declaration is provided with the product in simplified form, that answer still counts, whatever the answer to `doc_internet_address_applicable`, and `false` there gives VIOLATED (example E29). The form `user_information_report` asks the same as `doc_internet_address_applicable` in `conformity_and_support.doc_address_applicable`, and there `true` without an address gives VIOLATED. Give the same answer in both forms: Seetrex does not compare them.

## The blank form

This is the template file of the category, byte for byte. Sent unchanged, it gives the result below.

```json
{
  "schema": "seetrex.attestation.v2",
  "category": "conformity_declaration_report",
  "attested_via": "person",
  "payload": {
    "product_class": "critical",
    "procedure": "internal_control",
    "class_i_standards_applied_in_full": false,
    "certification_assurance_at_least_substantial": false,
    "free_and_open_source": {
      "is_foss": false,
      "technical_documentation_public_at_placing": false
    },
    "assessment_carried_out": false,
    "doc_drawn_up": false,
    "annex_v": {
      "product_identification": false,
      "manufacturer_name_and_address": false,
      "sole_responsibility_statement": false,
      "object_of_declaration": false,
      "union_harmonisation_conformity_statement": false,
      "standards_or_specifications_referenced": false,
      "point_7_applicable_elements_present": false,
      "signed_place_date_name_function": false
    },
    "ce_marking_affixed_before_placing": false,
    "doc_provided_with_product": {
      "form": "none",
      "simplified_contains_exact_internet_address": false
    },
    "doc_internet_address_applicable": false,
    "doc_internet_address_published": false
  }
}
```

Result: VIOLATED.

## The fields

Each row is one member of the `payload` object; a path joins the names of nested members with a dot. In the column required, yes means that the member must be present and no means that it may be left out.

| path | type | required | asserts | provision | quote | note |
|---|---|---|---|---|---|---|
| `product_class` | enum: default, important_i, important_ii, critical | yes | The class of the product, which decides the conformity assessment procedures it may use: important_i is an important product that falls under class I as set out in Annex III; important_ii is an important product that falls under class II as set out in Annex III; critical is a critical product listed in Annex IV; default is a product that is none of these three. | Article 32(2) | an important product with digital elements that falls under class I as set out in Annex III | — |
| `procedure` | enum: internal_control, eu_type_examination, full_qa, certification | yes | The conformity assessment procedure the manufacturer used to demonstrate conformity. | Article 32(1) | The manufacturer shall demonstrate conformity with the essential cybersecurity requirements by using any of the following procedures | — |
| `class_i_standards_applied_in_full` | boolean | yes | For a product of class I, harmonised standards, common specifications or European cybersecurity certification schemes have been applied in full. | Article 32(2) | the manufacturer has not applied or has applied only in part harmonised standards, common specifications or European cybersecurity certification schemes | — |
| `certification_assurance_at_least_substantial` | boolean | yes | The European cybersecurity certification scheme applied is at assurance level at least substantial. | Article 32(3)(c) | where available and applicable, a European cybersecurity certification scheme pursuant to Article 27(9) of this Regulation at assurance level at least ‘substantial’ pursuant to Regulation (EU) 2019/881 | — |
| `free_and_open_source` | object | yes | Groups the declarations on the product qualifying as free and open-source software. | — | — | — |
| `free_and_open_source.is_foss` | boolean | yes | The product qualifies as free and open-source software. | Article 32(5) | Manufacturers of products with digital elements qualifying as free and open-source software | — |
| `free_and_open_source.technical_documentation_public_at_placing` | boolean | yes | The technical documentation is made available to the public at the time of the placing on the market. | Article 32(5) | provided that the technical documentation referred to in Article 31 is made available to the public at the time of the placing on the market of those products | — |
| `assessment_carried_out` | boolean | yes | The chosen conformity assessment procedure has been carried out. | Article 13(12), second subparagraph | They shall carry out the chosen conformity assessment procedures as referred to in Article 32 or have them carried out. | — |
| `doc_drawn_up` | boolean | yes | The EU declaration of conformity has been drawn up. | Article 13(12), third subparagraph | manufacturers shall draw up the EU declaration of conformity in accordance with Article 28 | — |
| `annex_v` | object | yes | Groups the declarations on the content of the EU declaration of conformity. | — | — | — |
| `annex_v.product_identification` | boolean | yes | The declaration contains the name, type and any additional information enabling the unique identification of the product. | Annex V, point 1 | Name and type and any additional information enabling the unique identification of the product with digital elements | — |
| `annex_v.manufacturer_name_and_address` | boolean | yes | The declaration contains the name and address of the manufacturer or of its authorised representative. | Annex V, point 2 | Name and address of the manufacturer or its authorised representative | — |
| `annex_v.sole_responsibility_statement` | boolean | yes | The declaration states that it is issued under the sole responsibility of the provider. | Annex V, point 3 | A statement that the EU declaration of conformity is issued under the sole responsibility of the provider | — |
| `annex_v.object_of_declaration` | boolean | yes | The declaration identifies its object in a way that allows its traceability. | Annex V, point 4 | Object of the declaration (identification of the product with digital elements allowing traceability | — |
| `annex_v.union_harmonisation_conformity_statement` | boolean | yes | The declaration states that its object is in conformity with the relevant Union harmonisation legislation. | Annex V, point 5 | A statement that the object of the declaration described above is in conformity with the relevant Union harmonisation legislation | — |
| `annex_v.standards_or_specifications_referenced` | boolean | yes | The declaration references the relevant harmonised standards, common specifications or cybersecurity certifications used. | Annex V, point 6 | References to any relevant harmonised standards used or any other common specification or cybersecurity certification in relation to which conformity is declared | — |
| `annex_v.point_7_applicable_elements_present` | boolean | yes | Where applicable, the declaration gives the name and number of the notified body, the procedure performed and the certificate issued. | Annex V, point 7 | Where applicable, the name and number of the notified body, a description of the conformity assessment procedure performed and identification of the certificate issued | — |
| `annex_v.signed_place_date_name_function` | boolean | yes | The declaration is signed for and on behalf of the manufacturer, with the place and date of issue and the name and function of the signatory. | Annex V, point 8 | Signed for and on behalf of: (place and date of issue): (name, function) (signature): | — |
| `ce_marking_affixed_before_placing` | boolean | yes | The CE marking was affixed before the product was placed on the market. | Article 30(3) | The CE marking shall be affixed before the product with digital elements is placed on the market | — |
| `doc_provided_with_product` | object | yes | Groups the declarations on the EU declaration of conformity provided with the product. | — | — | — |
| `doc_provided_with_product.form` | enum: full_copy, simplified, none | yes | The form in which the EU declaration of conformity is provided with the product. | Article 13(20) | Manufacturers shall either provide a copy of the EU declaration of conformity or a simplified EU declaration of conformity with the product with digital elements. | — |
| `doc_provided_with_product.simplified_contains_exact_internet_address` | boolean | yes | The simplified EU declaration of conformity contains the exact internet address at which the full declaration can be accessed. | Article 13(20) | it shall contain the exact internet address at which the full EU declaration of conformity can be accessed | — |
| `doc_internet_address_applicable` | boolean | yes | Giving an internet address at which the EU declaration of conformity can be accessed is applicable to the product. | Annex II, point 6 | where applicable, the internet address at which the EU declaration of conformity can be accessed | — |
| `doc_internet_address_published` | boolean | yes | The internet address at which the EU declaration of conformity can be accessed is published. | Annex II, point 6 | where applicable, the internet address at which the EU declaration of conformity can be accessed | — |

## The filled form

This is a `payload` object with every member present. Placed as the `payload` of the blank form, it gives the result below.

```json
{
  "annex_v": {
    "manufacturer_name_and_address": true,
    "object_of_declaration": true,
    "point_7_applicable_elements_present": true,
    "product_identification": true,
    "signed_place_date_name_function": true,
    "sole_responsibility_statement": true,
    "standards_or_specifications_referenced": true,
    "union_harmonisation_conformity_statement": true
  },
  "assessment_carried_out": true,
  "ce_marking_affixed_before_placing": true,
  "certification_assurance_at_least_substantial": true,
  "class_i_standards_applied_in_full": true,
  "doc_drawn_up": true,
  "doc_internet_address_applicable": true,
  "doc_internet_address_published": true,
  "doc_provided_with_product": {
    "form": "simplified",
    "simplified_contains_exact_internet_address": true
  },
  "free_and_open_source": {
    "is_foss": false,
    "technical_documentation_public_at_placing": true
  },
  "procedure": "certification",
  "product_class": "important_ii"
}
```

Result: SATISFIED.

## Examples

Each example starts from the filled form, sets each changed path to the value shown and leaves out each omitted path; nothing else changes.

| id | changed (path = value; ...) | omitted | result | reason |
|---|---|---|---|---|
| E1 | `product_class` = `"important_i"` | — | SATISFIED | — |
| E2 | `product_class` = `"important_i"`; `class_i_standards_applied_in_full` = `false` | — | VIOLATED | — |
| E3 | `product_class` = `"critical"` | — | SATISFIED | — |
| E4 | `product_class` = `"critical"`; `procedure` = `"internal_control"` | — | VIOLATED | — |
| E5 | `product_class` = `"default"`; `procedure` = `"internal_control"`; `certification_assurance_at_least_substantial` = `false` | — | SATISFIED | — |
| E6 | `product_class` = `"class_iii"` | — | REFUSED | `attestation_payload_shape_invalid` |
| E7 | `procedure` = `"internal_control"` | — | VIOLATED | — |
| E8 | `procedure` = `"eu_type_examination"`; `certification_assurance_at_least_substantial` = `false` | — | SATISFIED | — |
| E9 | `procedure` = `"self_assessment"` | — | REFUSED | `attestation_payload_shape_invalid` |
| E10 | `certification_assurance_at_least_substantial` = `false` | — | VIOLATED | — |
| E11 | `free_and_open_source.is_foss` = `true`; `certification_assurance_at_least_substantial` = `false` | — | SATISFIED | — |
| E12 | `free_and_open_source.is_foss` = `true`; `free_and_open_source.technical_documentation_public_at_placing` = `false`; `certification_assurance_at_least_substantial` = `false` | — | VIOLATED | — |
| E13 | `free_and_open_source.is_foss` = `true`; `procedure` = `"internal_control"` | — | SATISFIED | — |
| E14 | `assessment_carried_out` = `false` | — | VIOLATED | — |
| E15 | `doc_drawn_up` = `false` | — | VIOLATED | — |
| E16 | `annex_v.product_identification` = `false` | — | VIOLATED | — |
| E17 | `annex_v.manufacturer_name_and_address` = `false` | — | VIOLATED | — |
| E18 | `annex_v.sole_responsibility_statement` = `false` | — | VIOLATED | — |
| E19 | `annex_v.object_of_declaration` = `false` | — | VIOLATED | — |
| E20 | `annex_v.union_harmonisation_conformity_statement` = `false` | — | VIOLATED | — |
| E21 | `annex_v.standards_or_specifications_referenced` = `false` | — | VIOLATED | — |
| E22 | `annex_v.point_7_applicable_elements_present` = `false` | — | VIOLATED | — |
| E23 | `product_class` = `"default"`; `procedure` = `"internal_control"`; `annex_v.point_7_applicable_elements_present` = `false` | — | SATISFIED | — |
| E24 | `annex_v.signed_place_date_name_function` = `false` | — | VIOLATED | — |
| E25 | `ce_marking_affixed_before_placing` = `false` | — | VIOLATED | — |
| E26 | `doc_provided_with_product.form` = `"none"` | — | VIOLATED | — |
| E27 | `doc_provided_with_product.form` = `"full_copy"`; `doc_provided_with_product.simplified_contains_exact_internet_address` = `false` | — | SATISFIED | — |
| E28 | `doc_provided_with_product.form` = `"copy"` | — | REFUSED | `attestation_payload_shape_invalid` |
| E29 | `doc_provided_with_product.simplified_contains_exact_internet_address` = `false` | — | VIOLATED | — |
| E30 | `doc_internet_address_applicable` = `false`; `doc_internet_address_published` = `false` | — | SATISFIED | — |
| E31 | `doc_internet_address_published` = `false` | — | AT_RISK | — |
| E32 | — | `doc_internet_address_published` | REFUSED | `attestation_payload_shape_invalid` |
| E33 | `assessment_carried_out` = `null` | — | REFUSED | `attestation_payload_shape_invalid` |
| E34 | — | `free_and_open_source` | REFUSED | `attestation_payload_shape_invalid` |
| E35 | — | `annex_v` | REFUSED | `attestation_payload_shape_invalid` |
| E36 | — | `doc_provided_with_product` | REFUSED | `attestation_payload_shape_invalid` |

## Notices

These results are Seetrex's reading of what is declared in the form; they are not a conformity assessment, and Seetrex does not verify the declaration.

Publishing which declared values give which result shows how to obtain a result by declaring; that is inherent to a self-declaration. The declaration is the manufacturer's, and Seetrex does not verify it.

A result is stated only where the text or the examples of a page give it; nothing is stated about any other combination of values.

The contract file `bin/contract/attestation-contract-1.json` of this repository asks for the strict form of each value; the server also accepts some looser forms, which are not documented. The server refuses, for their shape, some values that file cannot express, including: a date, or the date part of a datetime, in the strict form that is no calendar day; an event form whose `lifecycle_status` is `in_progress` and that leaves out its `incident_ref`; the sha256 of an empty file as the `artifact_sha256` of `technical_documentation_report`.

Everything on these pages other than the quotations, the templates and the examples is Seetrex's wording, pending legal review. Quotations: Regulation (EU) 2024/2847, Official Journal text.

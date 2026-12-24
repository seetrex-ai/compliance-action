# Attestation form `secure_config_report`

This page is generated from the Seetrex sources; do not edit it by hand.

The form of category `secure_config_report` is read by the ruleset `cra-annex1-secure-config-updates`.

Besides this form, the ruleset of this category reads no other document.

SATISFIED, AT_RISK and VIOLATED are results of the ruleset for the document; NO_VERDICT means that the ruleset gives no result for it; REFUSED means that the document is refused, for the reason shown, and no result is computed.

## The blank form

This is the template file of the category, byte for byte. Sent unchanged, it gives the result below.

```json
{
  "schema": "seetrex.attestation.v2",
  "category": "secure_config_report",
  "attested_via": "person",
  "payload": {
    "secure_configuration": {
      "secure_by_default": false,
      "tailor_made_agreement": false,
      "reset_to_original_supported": false
    },
    "security_updates_capability": {
      "updates_mechanism": false,
      "auto_updates": {
        "applicability_assessed": false,
        "applicable": false,
        "installed_within_appropriate_timeframe": false,
        "default_enabled": false,
        "opt_out_mechanism": false,
        "user_notification": false,
        "postpone_option": false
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
| `secure_configuration` | object | yes | Groups the declarations on the configuration with which the product is made available on the market. | — | — | — |
| `secure_configuration.secure_by_default` | boolean | yes | The product is made available on the market with a secure by default configuration. | Annex I, Part I, point 2(b) | be made available on the market with a secure by default configuration | — |
| `secure_configuration.tailor_made_agreement` | boolean | yes | The manufacturer and a business user have agreed otherwise for a tailor-made product. | Annex I, Part I, point 2(b) | unless otherwise agreed between manufacturer and business user in relation to a tailor-made product with digital elements | — |
| `secure_configuration.reset_to_original_supported` | boolean | yes | The product can be reset to its original state. | Annex I, Part I, point 2(b) | including the possibility to reset the product to its original state | — |
| `security_updates_capability` | object | yes | Groups the declarations on addressing vulnerabilities through security updates. | — | — | — |
| `security_updates_capability.updates_mechanism` | boolean | yes | Vulnerabilities of the product can be addressed through security updates. | Annex I, Part I, point 2(c) | ensure that vulnerabilities can be addressed through security updates | — |
| `security_updates_capability.auto_updates` | object | yes | Groups the declarations on automatic security updates. | — | — | — |
| `security_updates_capability.auto_updates.applicability_assessed` | boolean | yes | The manufacturer has assessed whether automatic security updates are applicable to the product. | Annex I, Part I, point 2(c) | including, where applicable, through automatic security updates | — |
| `security_updates_capability.auto_updates.applicable` | boolean | yes | Automatic security updates are applicable to the product. | Annex I, Part I, point 2(c) | including, where applicable, through automatic security updates | — |
| `security_updates_capability.auto_updates.installed_within_appropriate_timeframe` | boolean | yes | Automatic security updates are installed within an appropriate timeframe. | Annex I, Part I, point 2(c) | automatic security updates that are installed within an appropriate timeframe | — |
| `security_updates_capability.auto_updates.default_enabled` | boolean | yes | Automatic security updates are enabled as a default setting. | Annex I, Part I, point 2(c) | installed within an appropriate timeframe enabled as a default setting | — |
| `security_updates_capability.auto_updates.opt_out_mechanism` | boolean | yes | A clear and easy-to-use opt-out mechanism for automatic security updates is provided. | Annex I, Part I, point 2(c) | with a clear and easy-to-use opt-out mechanism | — |
| `security_updates_capability.auto_updates.user_notification` | boolean | yes | Users are notified of available updates. | Annex I, Part I, point 2(c) | through the notification of available updates to users | — |
| `security_updates_capability.auto_updates.postpone_option` | boolean | yes | Users have the option to temporarily postpone updates. | Annex I, Part I, point 2(c) | and the option to temporarily postpone them | — |

## The filled form

This is a `payload` object with every member present. Placed as the `payload` of the blank form, it gives the result below.

```json
{
  "secure_configuration": {
    "reset_to_original_supported": true,
    "secure_by_default": true,
    "tailor_made_agreement": false
  },
  "security_updates_capability": {
    "auto_updates": {
      "applicability_assessed": true,
      "applicable": true,
      "default_enabled": true,
      "installed_within_appropriate_timeframe": true,
      "opt_out_mechanism": true,
      "postpone_option": true,
      "user_notification": true
    },
    "updates_mechanism": true
  }
}
```

Result: SATISFIED.

## Examples

Each example starts from the filled form, sets each changed path to the value shown and leaves out each omitted path; nothing else changes.

| id | changed (path = value; ...) | omitted | result | reason |
|---|---|---|---|---|
| E1 | `secure_configuration.secure_by_default` = `false` | — | VIOLATED | — |
| E2 | `secure_configuration.tailor_made_agreement` = `true` | — | SATISFIED | — |
| E3 | `secure_configuration.tailor_made_agreement` = `true`; `secure_configuration.secure_by_default` = `false` | — | SATISFIED | — |
| E4 | `secure_configuration.reset_to_original_supported` = `false` | — | VIOLATED | — |
| E5 | `security_updates_capability.updates_mechanism` = `false` | — | VIOLATED | — |
| E6 | `security_updates_capability.auto_updates.installed_within_appropriate_timeframe` = `false` | — | VIOLATED | — |
| E7 | `security_updates_capability.auto_updates.default_enabled` = `false` | — | VIOLATED | — |
| E8 | `security_updates_capability.auto_updates.opt_out_mechanism` = `false` | — | VIOLATED | — |
| E9 | `security_updates_capability.auto_updates.user_notification` = `false` | — | VIOLATED | — |
| E10 | `security_updates_capability.auto_updates.postpone_option` = `false` | — | VIOLATED | — |
| E11 | `security_updates_capability.auto_updates.applicable` = `false` | — | SATISFIED | — |
| E12 | `security_updates_capability.auto_updates.applicable` = `false`; `security_updates_capability.auto_updates.installed_within_appropriate_timeframe` = `false`; `security_updates_capability.auto_updates.default_enabled` = `false`; `security_updates_capability.auto_updates.opt_out_mechanism` = `false`; `security_updates_capability.auto_updates.user_notification` = `false`; `security_updates_capability.auto_updates.postpone_option` = `false` | — | SATISFIED | — |
| E13 | `security_updates_capability.auto_updates.applicability_assessed` = `false` | — | REFUSED | `document_not_evaluable` |
| E14 | `security_updates_capability.auto_updates.applicability_assessed` = `false`; `security_updates_capability.auto_updates.applicable` = `false` | — | AT_RISK | — |
| E15 | `security_updates_capability.auto_updates.applicability_assessed` = `false`; `security_updates_capability.auto_updates.applicable` = `false`; `security_updates_capability.updates_mechanism` = `false` | — | VIOLATED | — |
| E16 | — | `secure_configuration.tailor_made_agreement` | REFUSED | `attestation_payload_shape_invalid` |
| E17 | `security_updates_capability.auto_updates.applicable` = `null` | — | REFUSED | `attestation_payload_shape_invalid` |
| E18 | — | `secure_configuration` | REFUSED | `attestation_payload_shape_invalid` |
| E19 | — | `security_updates_capability` | REFUSED | `attestation_payload_shape_invalid` |
| E20 | — | `security_updates_capability.auto_updates` | REFUSED | `attestation_payload_shape_invalid` |

## Notices

These results are Seetrex's reading of what is declared in the form; they are not a conformity assessment, and Seetrex does not verify the declaration.

Publishing which declared values give which result shows how to obtain a result by declaring; that is inherent to a self-declaration. The declaration is the manufacturer's, and Seetrex does not verify it.

A result is stated only where the text or the examples of a page give it; nothing is stated about any other combination of values.

The contract file `bin/contract/attestation-contract-1.json` of this repository asks for the strict form of each value; the server also accepts some looser forms, which are not documented. The server refuses, for their shape, some values that file cannot express, including: a date, or the date part of a datetime, in the strict form that is no calendar day; an event form whose `lifecycle_status` is `in_progress` and that leaves out its `incident_ref`; the sha256 of an empty file as the `artifact_sha256` of `technical_documentation_report`.

Everything on these pages other than the quotations, the templates and the examples is Seetrex's wording, pending legal review. Quotations: Regulation (EU) 2024/2847, Official Journal text.

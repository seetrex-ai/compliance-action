## Seetrex Compliance

Evaluated at: 2099-08-08T08:08:08.123456Z

Scan in force created at: 2099-08-08T08:08:07.654321Z

| Obligation | Status | Outcome |
|---|---|---|
| `cra-art13-vulnerability-handling` | current | AT_RISK |
| `cra-art13-third-party-components` | not documented | - |
| `cra-art13-security-updates` | current | SATISFIED |
| `cra-annex1-access-data-protection` | not current | - |
| `cra-annex1-availability-resilience` | no verdict | - |
| `cra-annex1-monitoring-lifecycle` | not documented | - |
| `cra-annex1-secure-config-updates` | current | INDETERMINATE |
| `cra-annex1-secure-design` | not documented | - |
| `cra-annex1p2-cvd-disclosure` | current | VIOLATED |
| `cra-annex1p2-testing-distribution` | not documented | - |
| `cra-annex2-user-information` | not documented | - |
| `cra-art13-conformity-declaration` | not documented | - |
| `cra-art13-lifecycle-governance` | not documented | - |
| `cra-art13-technical-documentation` | not documented | - |
| `cra-art14-incident-reporting` | no event | - |
| `cra-art14-severe-incident-reporting` | no event | - |

Obligations in detail:

- **Vulnerability handling** (`cra-art13-vulnerability-handling`; CRA Article 13(8)): current, outcome AT_RISK. Applies from 2027-12-11.
  - Reason: Fixture reason one: the scan lists findings open for longer than the rule allows.
    - Fields the rule reads: `sbom`: `components`, `metadata.component.bom-ref`; `vuln_scan`: `Results[].Vulnerabilities[].Severity`
- **Third-party components** (`cra-art13-third-party-components`; CRA Article 13(5)-(6) and Annex I, Part II, point (1)): not documented. Applies from 2027-12-11.
  - Documented by `.seetrex/attestations/third_party_components_report.json`, read together with the SBOM that the Action produces on each push.
- **Security updates** (`cra-art13-security-updates`; CRA Article 13(8)-(9) and Annex I, Part II, point (8)): current, outcome SATISFIED. Applies from 2027-12-11.
- **Access control and data protection** (`cra-annex1-access-data-protection`; CRA Annex I, Part I, point (2)(d)-(g)): not current. Applies from 2027-12-11.
- **Availability and resilience** (`cra-annex1-availability-resilience`; CRA Annex I, Part I, point (2)(h)-(i)): no verdict. Applies from 2027-12-11.
- **Monitoring and lifecycle** (`cra-annex1-monitoring-lifecycle`; CRA Annex I, Part I, points (2)(a) and (2)(l)-(m)): not documented. Applies from 2027-12-11.
  - Documented by `.seetrex/attestations/monitoring_lifecycle_report.json`.
- **Secure configuration and updates** (`cra-annex1-secure-config-updates`; CRA Annex I, Part I, point (2)(b)-(c)): current, outcome INDETERMINATE. Applies from 2027-12-11.
  - The answer gives no reason for this outcome.
- **Secure design** (`cra-annex1-secure-design`; CRA Annex I, Part I, points (1) and (2)(j)-(k)): not documented. Applies from 2027-12-11.
  - Documented by `.seetrex/attestations/secure_design_report.json`.
- **Coordinated vulnerability disclosure** (`cra-annex1p2-cvd-disclosure`; CRA Annex I, Part II, points (4)-(6)): current, outcome VIOLATED. Applies from 2027-12-11.
  - Reason: Fixture reason two: the disclosure report does not state every obligation.
    - Fields the rule reads: `cvd_disclosure_report`: `cvd_policy.in_place`
  - Reason: Fixture reason three, with no fields.
- **Security testing and update distribution** (`cra-annex1p2-testing-distribution`; CRA Annex I, Part II, points (3) and (7)): not documented. Applies from 2027-12-11.
  - Documented by `.seetrex/attestations/security_testing_report.json`.
- **Information and instructions for the user** (`cra-annex2-user-information`; CRA Annex II): not documented. Applies from 2027-12-11.
  - Documented by `.seetrex/attestations/user_information_report.json`.
- **EU declaration of conformity** (`cra-art13-conformity-declaration`; CRA Article 13(12) and (20), Article 28 and Annex V): not documented. Applies from 2027-12-11.
  - Documented by `.seetrex/attestations/conformity_declaration_report.json`.
- **Manufacturer governance over the product lifecycle** (`cra-art13-lifecycle-governance`; CRA Article 13(7), (10)-(11), (14), (18)-(19) and (21)-(23)): not documented. Applies from 2027-12-11.
  - Documented by `.seetrex/attestations/manufacturer_governance_report.json`.
- **Technical documentation** (`cra-art13-technical-documentation`; CRA Article 13(4) and (13), Article 31 and Annex VII): not documented. Applies from 2027-12-11.
  - Documented by `.seetrex/attestations/technical_documentation_report.json`.
- **Reporting of actively exploited vulnerabilities** (`cra-art14-incident-reporting`; CRA Article 14(1)-(2)): no event. Applies from 2026-09-11.
  - No event on record: nothing was evaluated, and no document is missing (see the legend).
- **Reporting of severe incidents** (`cra-art14-severe-incident-reporting`; CRA Article 14(3)-(5)): no event. Applies from 2026-09-11.
  - No event on record: nothing was evaluated, and no document is missing (see the legend).

Legend:
- **current**: Fixture legend current.
- **not current**: Fixture legend not current.
- **no verdict**: Fixture legend no verdict.
- **not documented**: Fixture legend not documented.
- **no event**: Fixture legend no event: nothing was evaluated, and this is not a missing document.
- **applies from**: Fixture legend applies_from: the date of the Regulation.

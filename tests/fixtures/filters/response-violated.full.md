## Seetrex Compliance

Evaluated at: 2099-06-06T06:06:06.654321Z

Scan in force created at: 2099-06-05T05:05:05.123456Z

| Obligation | Status | Outcome |
|---|---|---|
| `cra-art13-vulnerability-handling` | current | VIOLATED |
| `cra-art13-third-party-components` | not current | - |
| `cra-art13-security-updates` | current | SATISFIED |
| `cra-annex1-access-data-protection` | no verdict | - |
| `cra-annex1-availability-resilience` | not documented | - |
| `cra-annex1-monitoring-lifecycle` | not documented | - |
| `cra-annex1-secure-config-updates` | current | INDETERMINATE |
| `cra-annex1-secure-design` | not documented | - |
| `cra-annex1p2-cvd-disclosure` | no verdict | - |
| `cra-annex1p2-testing-distribution` | not documented | - |
| `cra-annex2-user-information` | not documented | - |

Obligations in detail:

- **Vulnerability handling** (`cra-art13-vulnerability-handling`; CRA Article 13(8)): current, outcome VIOLATED.
- **Third-party components** (`cra-art13-third-party-components`; CRA Article 13(5)-(6) and Annex I, Part II, point (1)): not current.
- **Security updates** (`cra-art13-security-updates`; CRA Article 13(8)-(9) and Annex I, Part II, point (8)): current, outcome SATISFIED.
- **Access control and data protection** (`cra-annex1-access-data-protection`; CRA Annex I, Part I, point (2)(d)-(g)): no verdict.
- **Availability and resilience** (`cra-annex1-availability-resilience`; CRA Annex I, Part I, point (2)(h)-(i)): not documented.
  - Documented by `.seetrex/attestations/availability_resilience_report.json`.
- **Monitoring and lifecycle** (`cra-annex1-monitoring-lifecycle`; CRA Annex I, Part I, points (2)(a) and (2)(l)-(m)): not documented.
  - Documented by `.seetrex/attestations/monitoring_lifecycle_report.json`.
- **Secure configuration and updates** (`cra-annex1-secure-config-updates`; CRA Annex I, Part I, point (2)(b)-(c)): current, outcome INDETERMINATE.
- **Secure design** (`cra-annex1-secure-design`; CRA Annex I, Part I, points (1) and (2)(j)-(k)): not documented.
  - Documented by `.seetrex/attestations/secure_design_report.json`.
- **Coordinated vulnerability disclosure** (`cra-annex1p2-cvd-disclosure`; CRA Annex I, Part II, points (4)-(6)): no verdict.
- **Security testing and update distribution** (`cra-annex1p2-testing-distribution`; CRA Annex I, Part II, points (3) and (7)): not documented.
  - Documented by `.seetrex/attestations/security_testing_report.json`.
- **Information and instructions for the user** (`cra-annex2-user-information`; CRA Annex II): not documented.
  - Documented by `.seetrex/attestations/user_information_report.json`.

Legend:
- **current**: The engine's last verdict; at evaluated_at the documents in force are the ones it read and the engine gives the same result over them.
- **not current**: The engine's last verdict, kept as history; it does not stand at evaluated_at: the documents in force are not the ones it read, or the engine no longer gives this result over those same documents.
- **no verdict**: No verdict is on record over the documents in force. This is not a result.
- **not documented**: Not documented: there is no document in force of a kind this obligation reads.

Left out of this push:
- `vuln_scan`: the vulnerability report was not read (it was over its size cap, or the Action left it out); the obligations that read it are not current.
- `sbom_within_tolerance`: the SBOM was not recorded again; it is within tolerance of the one in force.

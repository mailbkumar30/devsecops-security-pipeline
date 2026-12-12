# Security Triage and Release Gate Policy

## Triage sequence

1. Confirm the finding is reproducible and identify the affected file, package, or image layer.
2. Determine whether the vulnerable code or dependency is reachable in the shipped application.
3. Assess attacker control, exploit preconditions, impact, exposure, and available mitigations.
4. Prioritize remediation using scanner severity plus application context.
5. Record the fix and rerun the relevant scanner and tests.

## Release gate

The release gate is implemented in `scripts/security_gate.py` and configured by `security/gate-policy.json`.

| Severity | Action |
|---|---|
| Critical | Block release |
| High | Block release |
| Medium | Warn; continue by default |
| Low | Informational |
| Unclassified | Block by default |

The policy maps numeric SARIF security-severity scores into severity bands. When no numeric score exists, SARIF levels map to High, Medium, and Low according to the policy. A rule-specific override takes precedence.

These are the portfolio project's configured policy decisions. They are not universal industry thresholds, and SARIF level mappings are not CVSS scores.

## Scope separation

The deployable application source under `app/` is scanned for the release decision. Intentionally vulnerable static-analysis examples under `security_lab/` are scanned separately to validate detection. They must not be imported, executed, deployed, or treated as vulnerabilities in the sample service.

## Handling secrets

- Never commit real credentials, tokens, private keys, or customer data.
- Use dummy markers in isolated demonstrations.
- If a real secret is exposed, revoke or rotate it immediately; deleting the file is not sufficient because Git history may retain it.

## Exceptions

Any future gate exception must identify the finding, business justification, compensating control, owner, approver, creation date, and expiry/review date. Exceptions should be narrow and time-bound. This repository does not yet implement an automated exception registry.

## Current coverage

The current release gate evaluates Semgrep SARIF. Gitleaks and Trivy scans run in parallel as independent reporting jobs; they are not yet normalized into this same policy engine.

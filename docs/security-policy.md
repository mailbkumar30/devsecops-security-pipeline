# Security Triage Policy

This lab uses scanner output to demonstrate a repeatable triage process.

## Triage sequence

1. Confirm the finding is reproducible and identify the affected file, package, or image layer.
2. Determine whether the vulnerable code or dependency is reachable in the shipped application.
3. Assess exploit preconditions, input control, impact, exposure, and available mitigations.
4. Prioritize remediation using scanner severity plus application context.
5. Record the fix and rerun the relevant scanner and tests.

## Semgrep training fixtures

The `security_lab/vulnerable_examples.py` file intentionally contains unsafe code patterns for static analysis. It must not be imported, executed, deployed, or used as an application module. Its purpose is to confirm that the custom Semgrep rules detect known patterns.

The paired `fixed_examples.py` file illustrates safer API choices. These are comparison examples, not universal solutions; correctness depends on how the surrounding application handles input and errors.

## Severity and risk

Semgrep rule severity is a scanner label. It is not a CVSS score or a final business-risk rating. Confirm attacker control, reachability, impact, and deployment context before assigning a contextual severity or CVSS score.

## Handling secrets

- Never commit real credentials, tokens, private keys, or customer data.
- Use dummy markers in isolated demonstrations.
- If a real secret is exposed, revoke or rotate it immediately; deleting the file is not sufficient because Git history may retain it.

## Gate policy

The pipeline currently reports scanner findings and validates the SAST rules. It does not yet block every vulnerability finding. Severity-based gates will be introduced only after the finding baseline and policy thresholds have been reviewed.

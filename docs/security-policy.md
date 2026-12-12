# Security Triage Policy

This lab uses scanner output to demonstrate a repeatable triage process.

## Triage sequence

1. Confirm the finding is reproducible and identify the affected file, package, or image layer.
2. Determine whether the vulnerable code or dependency is reachable in the shipped application.
3. Assess exploit preconditions, impact, exposure, and available mitigations.
4. Prioritize remediation using severity plus application context.
5. Record the fix and rerun the relevant scanner and tests.

## Handling secrets

- Never commit real credentials, tokens, private keys, or customer data.
- Use dummy markers in isolated demonstrations.
- If a real secret is exposed, revoke or rotate it immediately; deleting the file is not sufficient because Git history may retain it.

## Gate policy

The initial workflow is report-first: scanner findings are uploaded for review and do not yet block all builds. A later iteration will introduce explicit, documented severity thresholds after baseline noise is understood.

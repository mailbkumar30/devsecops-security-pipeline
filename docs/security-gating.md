# Release Security Gate

## Objective

The release gate turns static-analysis output into an explicit CI/CD decision. It is designed to be predictable, testable, and fail closed when a finding cannot be classified.

## Policy

| Severity | Action | Default pipeline behaviour |
|---|---|---|
| Critical | Block | Fail the release gate |
| High | Block | Fail the release gate |
| Medium | Warn | Continue, but surface a warning |
| Low | Informational | Record in the report |
| Unclassified | Block | Fail closed until triaged |

The policy is stored in `security/gate-policy.json`. Thresholds and rule-specific overrides are version-controlled and reviewable.

## How severity is assigned

The gate reads SARIF 2.1.0.

1. A rule-specific override in the policy takes precedence.
2. A numeric SARIF `security-severity` property is mapped using the configured score bands: Critical >= 9.0, High >= 7.0, Medium >= 4.0, otherwise Low.
3. If no numeric score exists, SARIF levels map as follows: `error` -> High, `warning` -> Medium, `note` -> Low.
4. Missing or unknown classification becomes `UNCLASSIFIED`, which blocks by default.

This mapping is a project policy, not a claim that Semgrep's ERROR/WARNING labels are CVSS scores. Numeric security-severity values are treated as severity scores according to the policy bands; a score should only be interpreted as CVSS when the scanner and rule metadata establish that basis.

## Scan scope

- The release decision scans the deployable application under `app/`.
- Intentionally vulnerable examples under `security_lab/` are scanned separately to test detection and remediation documentation.
- Training fixtures are not uploaded as release findings and do not cause the release gate to fail.

This prevents a deliberate training specimen from being mistaken for a vulnerability in the deployable service.

## Test strategy

The unit tests use synthetic SARIF documents to exercise:

- Empty scan -> PASS.
- Critical score -> BLOCK.
- High rule override -> BLOCK.
- Medium rule override or SARIF warning -> WARN.
- Low score -> PASS with an informational finding.
- Unclassified result -> BLOCK.
- Severity score boundary values.

The synthetic findings are test data, not claims that the application contains those vulnerabilities. The API remediation lab separately scans an intentionally vulnerable fixture and a safer counterpart, requiring BLOCK before the fix and PASS after it.

## Run locally

From the repository root:

```bash
python -m pytest -q
python scripts/security_gate.py \
  --sarif reports/production-semgrep.sarif \
  --policy security/gate-policy.json \
  --output-dir reports/gate
```

Generate the production SARIF first:

```bash
mkdir -p reports
semgrep scan --config auto --config .semgrep/rules.yml \
  --sarif --output reports/production-semgrep.sarif app/
```

## Reports

Each CI run publishes a `semgrep-security-assessment` artifact with:

- The SAST training-fixture vulnerability report (Markdown and JSON).
- The production release gate report (Markdown and JSON).
- Production-scope SARIF and training-lab SARIF evidence.
- API remediation before/after SARIF, individual gate reports, and a Markdown/JSON comparison showing the expected BLOCK-to-PASS transition.

## Operational considerations

- A finding is not automatically exploitable; confirm data flow, reachability, and runtime exposure.
- Rule overrides must be reviewed and justified. Do not lower severity solely to obtain a green build.
- Exceptions should be time-bound, documented, approved by the relevant owner, and revisited.
- Gate policy changes should be reviewed like code.
- The current gate applies to Semgrep SARIF. Gitleaks and Trivy remain independent scanning jobs; adding unified cross-tool policy evaluation is a later enhancement.

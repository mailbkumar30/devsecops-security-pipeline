# Unified Security Release Gate

## Objective

Phase 10 turns the parallel security jobs into one auditable release decision. The final job downloads evidence from the same GitHub Actions run, validates that each required report exists, normalizes findings, applies the version-controlled policy and publishes one PASS/WARN/BLOCK decision.

The gate is implemented in `scripts/unified_security_gate.py`. Its policy and exception registry are:

- `security/unified-release-policy.json`
- `security/release-exceptions.json`

## Evidence consumed

| Scanner / control | Input | Release use |
|---|---|---|
| Semgrep | `production-semgrep.sarif` from `semgrep-security-assessment` | Production application findings, using the Phase 4 rule overrides and SARIF mapping |
| Gitleaks | `results.sarif` from `gitleaks-results.sarif` | Any finding blocks; no exception path for secrets |
| Python SCA | `pip-audit.json` from `sca-dependency-assessment` | Any known dependency vulnerability blocks |
| Trivy filesystem | `trivy-fs.json` from `filesystem-security-assessment` | OS/library vulnerabilities, secrets and misconfigurations |
| Trivy container | `trivy-image.json` from `container-image-sca-assessment` | Vulnerabilities in the built runtime image |
| Container remediation comparison | `container-remediation-comparison.json` from the same container artifact | Must return PASS with every policy check true |

The DAST job is a required validation job, but it scans an intentionally vulnerable localhost training application. Its expected findings are deliberately excluded from the release finding set. Trivy filesystem findings under `security_lab/` and `tests/` are also excluded because those directories are training/test material, not deployable application content. Gitleaks continues to scan the full Git history.

## Decision policy

| Condition | Action |
|---|---|
| Critical | BLOCK |
| High | BLOCK |
| Medium | WARN; continue by default |
| Low | INFO |
| Unknown / unclassified severity | BLOCK (fail closed) |
| Any known vulnerability in Python dependency audit | BLOCK |
| Any Gitleaks or Trivy secret finding | BLOCK |
| Missing or malformed required evidence | BLOCK |
| Failed container remediation comparison | BLOCK |
| Failed required workflow job | BLOCK |

The thresholds are project policy, not universal risk criteria. Scanner severities are not silently represented as CVSS scores.

The unified job runs with `if: always()` after the scanner jobs. Scanner-specific findings can therefore be uploaded as evidence rather than preventing aggregation. Evidence-generation failures still block through failed job outcomes or missing/invalid artifacts.

## Exceptions

The initial registry is empty:

```json
{
  "schema_version": "1.0",
  "exceptions": []
}
```

An approved entry must include:

- Unique exception ID, scanner and finding ID.
- Exact package or path scope.
- Business justification and compensating control.
- Finding owner and approving reviewer.
- Creation and expiry dates, with a maximum lifetime of 90 days.
- Approved status.

An exception suppresses only the exact matching finding while active. It does not suppress other findings from the same scanner or package. Expired exceptions no longer apply.

Gitleaks secrets cannot be excepted. Missing or malformed evidence, failed required workflow jobs and failed container remediation comparisons cannot be excepted. If a real secret is detected, rotate/revoke it; a gate exception is not an acceptable substitute.

## Reports

The final workflow job uploads the `unified-security-release-decision` artifact containing:

- `unified-release-gate.md` — human-readable decision and findings.
- `unified-release-gate.json` — machine-readable scanner summaries, job results, severity/action counts, and exception references.

## Local execution

Place the downloaded scanner artifacts under the following directories:

```text
evidence/
├── semgrep/       # production-semgrep.sarif
├── gitleaks/      # one Gitleaks SARIF file
├── sca/           # pip-audit.json
├── filesystem/    # trivy-fs.json
└── container/     # trivy-image.json and container-remediation-comparison.json
```

Then run:

```bash
python scripts/unified_security_gate.py \
  --evidence-dir evidence \
  --policy security/unified-release-policy.json \
  --exceptions security/release-exceptions.json \
  --jobs-json '{"tests":"success","sast":"success","secret_scan":"success","filesystem_scan":"success","container_scan":"success","dast":"success","sca":"success","dependency_review":"skipped"}' \
  --event-name push \
  --output-dir reports/unified-gate
```

Run the unit tests:

```bash
python -m pytest -q tests/test_unified_security_gate.py
```

## Required repository setting

The job produces a GitHub Actions status check named **Unified security release gate**. Configure the repository's branch protection rule or ruleset to require that status check for the protected branch. This project commit updates workflow code and documentation; it does not change repository branch-protection settings.

## Limitations

- A successful decision applies only to the evidence and policy used for that workflow run.
- A clean scanner report is not proof that the system is vulnerability-free.
- The current DAST scan remains a training-target validation, not an authenticated scan of the deployable service.
- Deployment approvals, image signing, provenance attestations and runtime monitoring are later lifecycle stages.

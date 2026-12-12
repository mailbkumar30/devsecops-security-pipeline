# Semgrep SAST Lab

This folder contains two static-analysis fixtures:

- `vulnerable_examples.py`: intentionally unsafe code patterns that should be detected.
- `fixed_examples.py`: safer API choices that should not trigger the repository's custom rules.

**Safety boundary:** do not import or execute the vulnerable fixture. It exists only as source code for static scanning. The main application does not import it.

## Run the validation and generate a report

From the repository root:

```bash
python -m pip install semgrep==1.189.0
python scripts/verify_semgrep_lab.py
```

The script verifies four detections in the vulnerable fixture, confirms that the safer comparison fixture produces no matching custom findings, and generates:

- `reports/vulnerability-report.md`
- `reports/vulnerability-report.json`

The CI workflow uploads these reports and the raw Semgrep SARIF file as the `semgrep-vulnerability-assessment` workflow artifact.

## Rule mapping

| Rule ID | Risk | CWE | Safer direction |
|---|---|---|---|
| `python-dangerous-eval` | Dynamic code evaluation | CWE-95 | Parse literals with `ast.literal_eval` when that is the actual requirement |
| `python-shell-true` | Shell command injection risk | CWE-78 | Pass an argument list and avoid shell interpretation |
| `python-unsafe-pickle` | Untrusted deserialization | CWE-502 | Use a data-only format such as JSON where appropriate |
| `python-weak-md5` | Risky cryptographic algorithm | CWE-327 | Use a modern hash such as SHA-256 when a cryptographic hash is needed |

## Interpreting the report

The report records the Semgrep rule severity, source path, and line number. Semgrep rule severity is not a CVSS score or a final application risk rating. The report intentionally leaves CVSS unassigned because the fixtures do not establish attacker control, exploitability, or deployment context.

These rules are focused teaching examples, not a complete security policy. A finding requires investigation in its application context.

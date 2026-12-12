# API Security Remediation Lab

## Purpose

This lab demonstrates a small API security review cycle: detect insecure endpoint patterns, classify them through the repository's security-gate policy, remediate the code, and rescan to verify the result.

The deliberately vulnerable source is security_lab/api_vulnerable.py. It is a static-analysis specimen only; do not import, run, expose, or deploy it. The safer teaching counterpart is security_lab/api_fixed.py.

## Vulnerability scenarios

| Scenario | CWE | Vulnerable implementation | Remediation |
|---|---|---|---|
| SQL injection | CWE-89 | User-controlled search text interpolated into an SQL f-string | Parameterized SQL with bound parameters |
| Hardcoded API key | CWE-798 | API key literal embedded in source and compared directly | Runtime secret configuration and hmac.compare_digest |
| Broken object-level authorization (BOLA / IDOR) | CWE-639 | Invoice fetched by identifier without an owner constraint | Scope the query to both invoice ID and authenticated owner ID |

These are representative source patterns, not a complete API-security test suite. A real service also needs framework-specific authentication, authorization middleware, tenant isolation, schema validation, rate limits, audit logging, and integration tests.

## Risk classification

The policy in security/gate-policy.json maps each of the three API rule IDs to HIGH. Under the existing gate, HIGH blocks. This is a deliberately conservative training policy tier; it is not a CVSS score. Actual risk depends on data flow, reachability, deployment exposure, privileges, and business impact.

## CI verification sequence

The verify_api_remediation.py script performs this sequence:

1. Run Semgrep against api_vulnerable.py and save api-vulnerable.sarif.
2. Evaluate those findings with the existing security_gate.py policy engine. The expected decision is BLOCK.
3. Run the same rules against api_fixed.py and save api-fixed.sarif.
4. Evaluate the second scan using the same policy. The expected decision is PASS.
5. Fail CI if any expected vulnerable pattern is missed, any of the three patterns remains in the fixed source, or the before/after gate decisions are wrong.
6. Generate a Markdown/JSON comparison report and individual before/after gate reports.

The intended CI result is not a failing workflow. The vulnerable fixture is expected to be blocked inside the verification script; the script succeeds only when the fixed fixture passes and all comparisons are correct.

## Run locally

Install the repository dependencies and Semgrep:

    python -m pip install -r requirements.txt
    python -m pip install semgrep==1.189.0
    python scripts/verify_api_remediation.py
    python -m pytest -q

Reports are written under reports/api-remediation/:

- api-remediation-report.md and .json
- api-vulnerable.sarif and api-fixed.sarif
- vulnerable-gate/ and fixed-gate/ Markdown/JSON gate reports

## Limitations

- Static pattern matches do not prove exploitability or reachability.
- The safer file is illustrative and is not a complete production API.
- No real credentials, production data, or third-party services are used.
- The vulnerable fixture must remain outside the deployable application and must never be executed or deployed.

# Dynamic Application Security Testing (DAST) Lab

## Objective

Phase 6 adds runtime security testing with OWASP ZAP. Unlike SAST, which inspects source code, DAST sends HTTP requests to a running application and observes responses.

The target is a deliberately vulnerable API in security_lab/dast_app.py. It binds only to 127.0.0.1:8081 and uses an in-memory SQLite database populated with synthetic data. Do not expose it, deploy it, or scan systems without explicit authorization.

## Scenarios

| Scenario | Runtime behavior | Security concern |
|---|---|---|
| SQL injection | User-supplied search text is interpolated into a SQL statement | CWE-89 |
| Broken object-level authorization (BOLA / IDOR) | An invoice can be fetched without authentication or owner validation | CWE-639 |
| Missing browser security header | Responses omit X-Content-Type-Options | CWE-693 |
| Error information disclosure | Database error details are returned to the caller | CWE-209 |

## Scan architecture

1. CI starts the isolated API on the runner's loopback interface.
2. The OpenAPI definition in security_lab/dast-openapi.json describes only the local API.
3. A read-only runtime probe confirms the deliberately vulnerable behavior using synthetic in-memory records.
4. The official OWASP ZAP Docker image runs zap-api-scan.py against the OpenAPI definition. ZAP imports the API and performs an API-tuned active scan.
5. ZAP emits HTML and JSON reports. The report verifier confirms that the report covers only 127.0.0.1:8081 and contains both the SQL Injection alert (plugin ID 40018) and the expected X-Content-Type-Options alert (plugin ID 10021). The report directory is made writable for ZAP's unprivileged container user before the scan.
6. CI uploads the HTML/JSON reports as a workflow artifact.

ZAP's API scan is an active scan. It is intentionally scoped to this disposable local target only. ZAP documentation: https://www.zaproxy.org/docs/docker/api-scan/.

## Local run

Terminal 1:

    python -m security_lab.dast_app

Terminal 2:

    python scripts/probe_dast_target.py
    mkdir -p reports/dast
    docker run --rm --network host \
      -v "$PWD:/zap/wrk/:rw" \
      ghcr.io/zaproxy/zaproxy:stable \
      zap-api-scan.py \
      -t /zap/wrk/security_lab/dast-openapi.json \
      -f openapi \
      -r /zap/wrk/reports/dast/zap-report.html \
      -J /zap/wrk/reports/dast/zap-report.json \
      -I
    python scripts/verify_dast_report.py \
      --report reports/dast/zap-report.json

The report directory is generated locally and ignored by Git.

## CI behavior

The DAST - OWASP ZAP API scan job is separate from the production release scan. It starts the local fixture, checks the known runtime weaknesses, runs ZAP, validates target scope and findings, uploads the HTML/JSON reports, and then shuts down the target process.

The DAST job is a training demonstration and is not currently a unified release gate for the deployable app/ service. The existing Phase 4 release gate still evaluates the production Semgrep SARIF. ZAP alert coverage is not a substitute for authenticated testing, manual verification, or business-logic testing.

## Limitations

- Generic DAST scanners cannot reliably establish BOLA without meaningful multi-user identities, authenticated contexts, and object ownership expectations.
- The runtime probes demonstrate the synthetic SQL injection and unauthorized invoice access directly; they do not replace broader fuzzing and authorization test matrices.
- A finding requires triage for reachability, exploitability, and business impact.
- Never expose the intentionally vulnerable training service to a public or untrusted network.

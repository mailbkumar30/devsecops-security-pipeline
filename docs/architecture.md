# Architecture

## CI flow

1. A push or pull request starts the GitHub Actions workflow.
2. The test job installs the small Python test dependency set and runs pytest.
3. The static-analysis job runs Semgrep against the repository.
4. The secret-scanning job checks repository content and Git history with Gitleaks.
5. Trivy scans the filesystem for vulnerabilities, secrets, and misconfigurations.
6. The container job builds the sample Docker image and scans it with Trivy.
7. The DAST job starts a deliberately vulnerable API bound to runner localhost, verifies the known runtime weaknesses, and runs the OWASP ZAP API active scan against its OpenAPI definition.
8. SAST, API-remediation, and DAST reports are uploaded as workflow artifacts. Semgrep SARIF is also uploaded to GitHub Code Scanning where supported.

## Trust boundaries

- Pull-request code is untrusted input. Workflow permissions are kept minimal.
- The workflow does not require production credentials.
- Scanner output is treated as evidence requiring triage, not as proof of exploitability.
- The sample HTTP service is for local demonstration only.
- The DAST training API binds only to 127.0.0.1:8081, uses synthetic in-memory data, and is shut down after the scan. The active scan is scoped to this local fixture; it is not run against the deployable application or public systems.

# Architecture

## CI flow

1. A push or pull request starts the GitHub Actions workflow.
2. The test job installs the small Python test dependency set and runs pytest.
3. The static-analysis job runs Semgrep against the repository.
4. The secret-scanning job checks repository content and Git history with Gitleaks.
5. Trivy scans the filesystem for vulnerabilities, secrets, and misconfigurations.
6. The container job refreshes the base image and OS packages, upgrades bundled pip, smoke-tests the running container, scans OS and language package vulnerabilities with Trivy, generates a CycloneDX image SBOM, and compares results with a saved pre-remediation baseline.
7. The DAST job starts a deliberately vulnerable API bound to runner localhost, verifies the known runtime weaknesses, and runs the OWASP ZAP API active scan against its OpenAPI definition.
8. The SCA job audits direct and transitive Python dependencies, generates a CycloneDX SBOM, and verifies detection of an isolated vulnerable dependency fixture.
9. On pull requests, GitHub Dependency Review checks introduced dependencies; Dependabot proposes scheduled updates for Python and GitHub Actions.
10. SAST, API-remediation, DAST, Python SCA, and container SCA/SBOM/remediation reports are uploaded as workflow artifacts. Semgrep and Trivy SARIF are also uploaded to GitHub Code Scanning where supported.
11. The custom release gate remains Semgrep-focused; the container remediation comparison is a separate control. Deployment and runtime monitoring are future stages.

## Trust boundaries

- Pull-request code is untrusted input. Workflow permissions are kept minimal.
- The workflow does not require production credentials.
- Scanner output is treated as evidence requiring triage, not as proof of exploitability.
- The sample HTTP service is for local demonstration only.
- The DAST training API binds only to 127.0.0.1:8081, uses synthetic in-memory data, and is shut down after the scan. The active scan is scoped to this local fixture; it is not run against the deployable application or public systems.
- Container SCA scans the locally built demonstration image. Its Debian Trixie runtime uses the system Python 3.13 package without installing pip or setuptools. CycloneDX verifies that these packaging tools are absent; the Trivy vulnerability report, runtime smoke-test result, and baseline comparison are uploaded as evidence. The container comparison checks remediation progress separately from the custom Semgrep release gate.
- SCA tooling runs in a separate virtual environment from application dependencies. The generated SBOM excludes scanner tooling and the deliberately vulnerable dependency fixture.

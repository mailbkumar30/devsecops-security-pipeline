# DevSecOps Security Pipeline

[![Security Pipeline](https://github.com/mailbkumar30/devsecops-security-pipeline/actions/workflows/security-scan.yml/badge.svg)](https://github.com/mailbkumar30/devsecops-security-pipeline/actions/workflows/security-scan.yml)
![Python](https://img.shields.io/badge/Python-3.11%2B-blue)
![GitHub Actions](https://img.shields.io/badge/CI-GitHub_Actions-2088FF?logo=githubactions&logoColor=white)
![License](https://img.shields.io/badge/License-MIT-green)

An educational DevSecOps project demonstrating automated security checks in a CI workflow. The pipeline runs static analysis, secret detection, dependency scanning, tests, container scanning, and a configurable release security gate.

> **Scope:** This is a demonstration lab, not a production certification or a replacement for risk-based security review. Do not commit real credentials or scan systems without authorization.

## Architecture

```mermaid
flowchart TD
    A[Developer push / pull request] --> B[GitHub Actions]
    B --> C[Python tests]
    B --> D[Production Semgrep scan: app/]
    B --> E[Training lab scan: security_lab/]
    B --> F[Gitleaks secret scan]
    B --> G[Trivy filesystem scan]
    B --> H[Trivy container scan]
    B --> I[DAST: localhost API + OWASP ZAP]
    D --> J[Policy-based release gate]
    E --> J[Training fixture verification]
    I --> K[DAST HTML/JSON report]
    D --> J[Policy-based release gate]
    J --> L[Gate report and CI decision]
    E --> M[SAST vulnerability report]
    F --> N[Workflow results]
    G --> N
    H --> H1[Container JSON + CycloneDX assessment]
    H1 --> N
    C --> N
    K --> N
    L --> N
    M --> N
```

## Security controls

| Control | Tool | What it checks |
|---|---|---|
| SAST | Semgrep | Static code patterns and repository-specific rules |
| Secret detection | Gitleaks | Credentials accidentally committed to Git history |
| Dependency / filesystem scan | Trivy | Known vulnerabilities, secrets, and misconfigurations |
| Unit tests | pytest | Expected application behaviour |
| Container scan | Trivy | Full-severity vulnerability inventory across OS and language packages in the built image |
| DAST | OWASP ZAP API Scan | Active testing of the isolated running API described by OpenAPI |
| SCA | pip-audit + OSV | Known vulnerabilities in direct and transitive Python dependencies |
| SBOM | CycloneDX + Trivy | Python environment SBOM and built-container image SBOM |
| PR dependency review | GitHub Dependency Review | Vulnerable dependencies introduced by pull requests |
| Release gate | Custom Python policy engine | Critical/High block, Medium warn, Low report |

## Semgrep SAST lab

The `security_lab/` directory contains isolated, intentionally vulnerable code specimens and safer comparisons. The vulnerable functions are **never imported or executed**; Semgrep analyzes them as source text.

| Rule ID | Demonstrated risk | CWE |
|---|---|---|
| `python-dangerous-eval` | Dynamic code evaluation | CWE-95 |
| `python-shell-true` | Shell command injection risk | CWE-78 |
| `python-unsafe-pickle` | Untrusted deserialization | CWE-502 |
| `python-weak-md5` | Risky cryptographic algorithm | CWE-327 |

Run the lab:

```bash
python -m pip install semgrep==1.189.0
python scripts/verify_semgrep_lab.py
```

## Phase 4: Risk-based release gate

The release gate is implemented in `scripts/security_gate.py` and configured in `security/gate-policy.json`.

| Severity | Action |
|---|---|
| Critical | Block release |
| High | Block release |
| Medium | Warn and continue by default |
| Low | Informational |
| Unclassified | Block (fail closed) |

The release scan targets deployable code under `app/`. Intentionally vulnerable lab examples are scanned separately so that demonstration findings do not contaminate the release decision.

The gate supports:
- Rule-specific severity overrides.
- Numeric SARIF security-severity score bands.
- SARIF error/warning/note fallback mapping.
- Markdown and JSON gate reports.
- Automated tests for block, warn, pass, and fail-closed scenarios.

**Important:** The configured mapping is a project policy. Semgrep rule labels are not CVSS scores. Numeric SARIF values are interpreted using the configured score bands, and unknown severities block by default.

Read [the release gate design](docs/security-gating.md) and [the security policy](docs/security-policy.md).


## Phase 5: API security remediation lab

The API lab demonstrates a complete static-analysis remediation cycle for three common API risks:

| Rule | Risk | CWE | Policy tier |
|---|---|---|---|
| api-sql-injection | SQL injection | CWE-89 | HIGH / Block |
| api-hardcoded-api-key | Hardcoded API-key authentication | CWE-798 | HIGH / Block |
| api-broken-object-authorization | BOLA / IDOR | CWE-639 | HIGH / Block |

The vulnerable specimen in security_lab/api_vulnerable.py is scanned as source text only. Its safer counterpart is security_lab/api_fixed.py. CI uses the same policy engine to verify BLOCK before remediation and PASS after remediation. The generated artifact includes before/after SARIF, gate reports, and a Markdown/JSON comparison report.

The HIGH policy tier is a repository-defined training classification, not a contextual CVSS score. See the API remediation lab guide in docs/api-security-remediation-lab.md.

Run the comparison locally after installing Semgrep:

    python scripts/verify_api_remediation.py


## Phase 6: Dynamic Application Security Testing (DAST)

The CI pipeline starts an intentionally vulnerable API on runner localhost and scans its OpenAPI definition with the official OWASP ZAP Docker image. Runtime probes confirm SQL injection behavior, unauthenticated invoice access, and missing response security headers. ZAP's HTML/JSON reports and a verified assessment are uploaded as the owasp-zap-dast-assessment artifact.

The DAST target binds only to 127.0.0.1:8081, uses synthetic in-memory data, and must never be deployed or exposed. This training job is separate from the production release gate.

See the DAST lab guide in docs/dast-lab.md.


## Phase 7: Software Composition Analysis (SCA)

The SCA job audits the Python dependency tree in requirements.txt with pip-audit and the OSV vulnerability service, generates a CycloneDX 1.6 JSON SBOM, and publishes a Markdown/JSON assessment.

A separate, non-installed training fixture uses urllib3 1.26.4 to verify detection of CVE-2021-33503. The old package is never added to the application's normal requirements or installed in the CI application environment.

GitHub Dependency Review checks dependency changes in pull requests, while Dependabot proposes weekly updates for Python packages and GitHub Actions.

See the SCA testing guide in docs/sca-testing.md.

## Phase 8: Container image SCA and SBOM

The container job now generates a full Trivy JSON vulnerability report for operating-system and language-specific packages, alongside a CycloneDX SBOM for the built image. A Python report generator validates both inputs and publishes Markdown/JSON summaries with package-class and severity counts.

The existing SARIF upload to GitHub Code Scanning remains. Container findings are report-only and are not yet integrated into the custom Semgrep release gate. The artifact is named `container-image-sca-assessment`.

See the [container image SCA guide](docs/container-image-sca.md) and [container SCA policy](security/container-sca-policy.json).


## Run locally

```bash
python -m venv .venv
source .venv/bin/activate
python -m pip install --upgrade pip
pip install -r requirements.txt
python -m pytest -q
```

Generate a production-scope SARIF file and evaluate the gate:

```bash
mkdir -p reports
semgrep scan --config auto --config .semgrep/rules.yml \
  --sarif --output reports/production-semgrep.sarif app/
python scripts/security_gate.py \
  --sarif reports/production-semgrep.sarif \
  --policy security/gate-policy.json \
  --output-dir reports/gate
```

Run the sample HTTP service:

```bash
python -m app.main
```

Open `http://localhost:8000/health`.

## CI evidence

Each successful SAST job publishes a `semgrep-security-assessment` artifact containing:

- Vulnerability assessment for the intentionally vulnerable training fixture.
- Release gate report in Markdown and JSON.
- Production-scope and training-lab SARIF evidence.

The separate DAST job publishes an `owasp-zap-dast-assessment` artifact containing the ZAP HTML/JSON report, verified Markdown/JSON assessment, runtime-probe results, and target log.

The SCA job publishes an `sca-dependency-assessment` artifact containing the Python CycloneDX SBOM, pip-audit JSON, known-vulnerable fixture evidence, and Markdown/JSON assessment.

The container job publishes a `container-image-sca-assessment` artifact containing the image CycloneDX SBOM, full Trivy JSON scan, existing SARIF output, and Markdown/JSON assessment.

Open the repository's **Actions** tab, select a run, and download the relevant artifact.

## Repository layout

```text
.
├── .github/workflows/security-scan.yml
├── .github/dependabot.yml
├── .semgrep/rules.yml
├── app/
├── tests/
│   ├── test_main.py
│   ├── test_security_gate.py
│   ├── test_sca_fixture.py
│   └── test_container_assessment.py
├── scripts/
│   ├── verify_semgrep_lab.py
│   ├── verify_api_remediation.py
│   ├── probe_dast_target.py
│   ├── verify_dast_report.py
│   ├── verify_sca_fixture.py
│   ├── generate_sca_report.py
│   ├── generate_container_assessment.py
│   └── security_gate.py
├── security/
│   ├── gate-policy.json
│   ├── sca-policy.json
│   └── container-sca-policy.json
├── security_lab/
│   ├── api_vulnerable.py
│   ├── api_fixed.py
│   ├── sca-vulnerable-requirements.txt
│   ├── dast_app.py
│   └── dast-openapi.json
├── docs/
│   ├── architecture.md
│   ├── security-policy.md
│   ├── security-gating.md
│   ├── api-security-remediation-lab.md
│   ├── dast-lab.md
│   ├── sca-testing.md
│   ├── container-image-sca.md
│   └── vulnerability-reporting.md
├── Dockerfile
├── requirements.txt
└── pytest.ini
```

## Limitations

- A scanner finding is a lead for investigation, not automatically a confirmed exploitable vulnerability.
- The current release gate evaluates Semgrep SARIF only; Gitleaks and Trivy remain independent jobs.
- Rule overrides and severity thresholds require review and should not be weakened merely to obtain a green build.
- Validate reachability, input control, runtime context, and business impact before final risk acceptance.

## License

MIT. See [LICENSE](LICENSE).

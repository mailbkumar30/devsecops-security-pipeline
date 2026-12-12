# DevSecOps Security Pipeline

[![Security Pipeline](https://github.com/mailbkumar30/devsecops-security-pipeline/actions/workflows/security-scan.yml/badge.svg)](https://github.com/mailbkumar30/devsecops-security-pipeline/actions/workflows/security-scan.yml)
![Python](https://img.shields.io/badge/Python-3.11%2B-blue)
![GitHub Actions](https://img.shields.io/badge/CI-GitHub_Actions-2088FF?logo=githubactions&logoColor=white)
![License](https://img.shields.io/badge/License-MIT-green)

An educational DevSecOps lifecycle project that integrates security into planning, development, build, verification, and release controls. GitHub Actions runs SAST, secret detection, dependency and container SCA, DAST, SBOM generation, vulnerability remediation checks, and a policy-based security gate. Deployment and runtime operations are documented as future stages rather than claimed as implemented.

> **Scope:** This is a demonstration lab, not a production certification or a replacement for risk-based security review. Do not commit real credentials or scan systems without authorization.

## DevSecOps lifecycle coverage

The project is being built incrementally across the software lifecycle. The status below distinguishes implemented CI controls from future lifecycle capabilities.

| Lifecycle stage | Status | Current coverage | Remaining work |
|---|---|---|---|
| Plan | Partial | Architecture, security policies, severity thresholds, release-gate design | Formal threat model, security requirements, risk register and ownership |
| Develop | Implemented | Semgrep SAST, Gitleaks, secure coding/remediation labs, pytest | Expand secure design and code review controls |
| Build | Implemented | Docker build, Python SCA, Trivy filesystem/image scans, CycloneDX SBOM | Image signing, provenance attestations and digest-pinned inputs |
| Verify | Implemented | Unit tests, OWASP ZAP DAST, API runtime probes, container runtime smoke test, scan comparison | Broader authenticated and integration testing |
| Release | Partial | Unified CI release decision across Semgrep, Gitleaks, Python SCA, Trivy filesystem and container scans; time-bound exceptions | Configure branch protection to require the gate, add formal release approvals and artifact provenance |
| Deploy | Planned | No deployment pipeline yet | Staging/production deployment, approvals, deployment policy and rollback |
| Operate and monitor | Planned | No production runtime monitoring yet | Runtime telemetry, alerting, incident response, patch and vulnerability management |

A green workflow means the configured checks passed; it does not prove that the application or image is vulnerability-free. The final Unified security release gate now aggregates the production scanner evidence and required job results. The earlier Semgrep-only gate remains a diagnostic policy report, while the container baseline comparison is a required input to the aggregate decision. GitHub branch protection must still be configured to require the Unified security release gate status check before merges are technically enforced.


## Architecture

```mermaid
flowchart TD
    A[Developer push / pull request] --> B[GitHub Actions]
    B --> C[Unit tests]
    B --> D[Production Semgrep SAST]
    B --> E[Gitleaks full-history scan]
    B --> F[Trivy filesystem scan]
    B --> G[Trivy container scan + SBOM]
    B --> H[Python dependency SCA]
    B --> I[OWASP ZAP DAST training target]
    D --> J[Production SARIF]
    E --> K[Gitleaks SARIF]
    F --> L[Trivy filesystem JSON]
    G --> M[Container JSON + CycloneDX + baseline comparison]
    H --> N[pip-audit JSON]
    C --> R[Unified security release gate]
    J --> R
    K --> R
    L --> R
    M --> R
    N --> R
    I -. validation job must succeed .-> R
    R --> S[PASS / WARN / BLOCK decision]
    S --> T[Unified release assessment artifact]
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
| Release gate | Unified custom Python policy engine | Aggregates Semgrep, Gitleaks, pip-audit, Trivy filesystem/container results and required job outcomes |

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

The existing SARIF upload to GitHub Code Scanning remains. Phase 8 creates the container scan and SBOM evidence; Phase 10 consumes the Trivy JSON and container remediation comparison in the unified release decision. The artifact is named `container-image-sca-assessment`.

See the [container image SCA guide](docs/container-image-sca.md) and [container SCA policy](security/container-sca-policy.json).

## Phase 9: Container vulnerability remediation and verification

Phase 9 uses the actual pre-remediation Trivy scan as a historical baseline. The baseline image recorded 252 findings (56 High, 89 Medium, 90 Low, 17 Unknown, and 0 Critical), including six findings against the bundled pip 25.0.1 and the later-discovered setuptools 70.3.0. The full High/Critical identities and original pip advisories are retained in `security/container-scan-baseline.json`; the baseline is not overwritten by remediation runs.

The Dockerfile now uses Chainguard's minimal `cgr.dev/chainguard/python:latest` runtime. Its documented runtime variant is non-root (UID 65532) and omits shells and package managers; the application needs only Python's standard library. CI verifies that pip and setuptools are absent from the CycloneDX SBOM. CI builds with `docker build --pull`, smoke-tests `GET /health` inside the container, scans the rebuilt image, regenerates the CycloneDX SBOM, and compares findings against the saved baseline.

The container-specific comparison fails for newly introduced High/Critical findings, an increase in combined High/Critical findings, no net reduction in total findings, or pip/setuptools components in the runtime image SBOM. It does not require zero findings. Phase 10 now consumes this comparison as one required input to the unified release decision.

### Latest verification evidence (12 December 2026)

The Chainguard runtime was validated in [GitHub Actions run #41](https://github.com/mailbkumar30/devsecops-security-pipeline/actions/runs/48963699329), on commit `213ea2b9536bb97b40f98b081a7ddfe8a7b2125f`.

| Measure | Pre-remediation baseline | Chainguard runtime |
|---|---:|---:|
| Total Trivy findings | 252 | 0 |
| Critical | 0 | 0 |
| High | 56 | 0 |
| Medium | 89 | 0 |
| Low | 90 | 0 |
| Unknown | 17 | 0 |
| CycloneDX components | — | 32 |
| pip / setuptools in runtime SBOM | Present in baseline image | Absent |

The comparison passed all seven container policy checks: total findings reduced, no new High/Critical identities, no increase in combined High/Critical findings, and no pip/setuptools components or findings. All 56 baseline High/Critical identities were absent in the new scan; no new High/Critical identities were introduced. The unit-test job passed **46 tests**, and the other applicable security jobs passed.

These are scan-time results, not a guarantee that the image is vulnerability-free. The `latest` tag is mutable; digest pinning and provenance verification remain part of Phase 11.

See the [container remediation guide](docs/container-remediation.md) and [remediation policy](security/container-remediation-policy.json).

## Phase 10: Unified security release gate

Phase 10 adds a final aggregation job that consumes evidence from the production Semgrep scan, Gitleaks full-history scan, Python pip-audit, Trivy filesystem scan, and Trivy container scan. It also requires the container remediation baseline comparison to pass and checks the outcome of the unit-test, SAST, secret-scan, filesystem, container, DAST-validation and SCA jobs. GitHub Dependency Review must pass on pull requests; it is skipped on direct pushes.

The aggregate policy is defined in `security/unified-release-policy.json` and implemented by `scripts/unified_security_gate.py`.

| Condition | Decision |
|---|---|
| Critical or High finding | BLOCK |
| Medium finding | WARN; continue by default |
| Low finding | Informational |
| Unknown / unclassified severity | BLOCK (fail closed) |
| Any known Python dependency vulnerability | BLOCK |
| Any Gitleaks or Trivy secret finding | BLOCK |
| Missing or malformed required evidence | BLOCK |
| Failed container remediation comparison | BLOCK |

The intentionally vulnerable DAST target is still required to pass its validation job, but its expected training findings are excluded from release findings. The `security_lab/` and `tests/` paths are excluded from Trivy filesystem release findings; Gitleaks still scans Git history.

### Time-bound exceptions

The initial registry in `security/release-exceptions.json` is empty. An exception must match one scanner and finding ID, with an exact package or path scope. It requires a business justification, compensating control, owner, approver, creation date and expiry date, and cannot exceed 90 days. Gitleaks secrets, missing evidence, failed required jobs and failed container baseline comparisons cannot be excepted. Expired exceptions no longer suppress findings.

### Required checks and remaining setup

The workflow publishes the `unified-security-release-decision` artifact with Markdown and JSON reports. The final job is named **Unified security release gate**. To make it a merge control rather than only a CI result, configure the repository's branch protection/ruleset to require that exact status check. That repository setting is not changed by this code commit.

See the [unified release gate guide](docs/unified-release-gate.md), [policy](security/unified-release-policy.json), and [exception registry](security/release-exceptions.json).

## Remaining lifecycle roadmap

- **Phase 11 — Supply-chain security:** review and pin build inputs, sign container images, and produce provenance/attestations.
- **Phase 12 — Secure deployment:** add staging deployment, environment approval, deployment checks and rollback.
- **Phase 13 — Runtime security:** add monitoring, alerting, continuous vulnerability assessment and incident response.
- **Phase 14 — Continuous improvement:** measure remediation time, recurring weaknesses, exception ageing and pipeline effectiveness.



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

The container job publishes a `container-image-sca-assessment` artifact containing the image CycloneDX SBOM, full Trivy JSON scan, existing SARIF output, container assessment, and before/after remediation comparison.

The final gate publishes a `unified-security-release-decision` artifact containing the aggregate Markdown/JSON decision, scanner summaries, job outcomes, finding actions, and exception application details.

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
│   ├── test_container_assessment.py
│   ├── test_container_scan_comparison.py
│   └── test_unified_security_gate.py
├── scripts/
│   ├── verify_semgrep_lab.py
│   ├── verify_api_remediation.py
│   ├── probe_dast_target.py
│   ├── verify_dast_report.py
│   ├── verify_sca_fixture.py
│   ├── generate_sca_report.py
│   ├── generate_container_assessment.py
│   ├── compare_container_scans.py
│   ├── unified_security_gate.py
│   └── security_gate.py
├── security/
│   ├── gate-policy.json
│   ├── sca-policy.json
│   ├── container-sca-policy.json
│   ├── container-remediation-policy.json
│   ├── container-scan-baseline.json
│   ├── unified-release-policy.json
│   └── release-exceptions.json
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
│   ├── container-remediation.md
│   ├── unified-release-gate.md
│   └── vulnerability-reporting.md
├── Dockerfile
├── requirements.txt
└── pytest.ini
```

## Limitations

- A scanner finding is a lead for investigation, not automatically a confirmed exploitable vulnerability.
- The Semgrep-only report remains a scanner-specific assessment. The Unified security release gate aggregates Semgrep, Gitleaks, Python SCA and Trivy evidence; the container baseline comparison is also required. Branch protection must be configured separately to require the aggregate status check.
- Rule overrides and severity thresholds require review and should not be weakened merely to obtain a green build.
- Validate reachability, input control, runtime context, and business impact before final risk acceptance.
- Deployment and runtime monitoring stages are not yet implemented; see the lifecycle roadmap above.

## License

MIT. See [LICENSE](LICENSE).

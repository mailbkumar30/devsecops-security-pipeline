# DevSecOps Security Pipeline

[![Security Pipeline](https://github.com/mailbkumar30/devsecops-security-pipeline/actions/workflows/security-scan.yml/badge.svg)](https://github.com/mailbkumar30/devsecops-security-pipeline/actions/workflows/security-scan.yml)
![Python](https://img.shields.io/badge/Python-3.11%2B-blue)
![GitHub Actions](https://img.shields.io/badge/CI-GitHub_Actions-2088FF?logo=githubactions&logoColor=white)
![License](https://img.shields.io/badge/License-MIT-green)

An educational DevSecOps project demonstrating automated security checks in a CI workflow. The pipeline runs static analysis, secret detection, dependency scanning, tests, and a container image scan.

> **Scope:** This is a demonstration lab, not a production certification or a replacement for risk-based security review. Do not commit real credentials or scan systems without authorization.

## Architecture

```mermaid
flowchart TD
    A[Developer push / pull request] --> B[GitHub Actions]
    B --> C[Python tests]
    B --> D[Semgrep SAST]
    B --> E[Gitleaks secret scan]
    B --> F[Trivy filesystem scan]
    B --> G[Trivy container scan]
    D --> H[SARIF findings]
    F --> H
    G --> H
    C --> I[Workflow result]
    E --> I
    H --> I
```

## Security controls

| Control | Tool | What it checks |
|---|---|---|
| SAST | Semgrep | Static code patterns and repository-specific rules |
| Secret detection | Gitleaks | Credentials accidentally committed to Git history |
| Dependency / filesystem scan | Trivy | Known vulnerabilities, secrets, and misconfigurations |
| Unit tests | pytest | Expected application behaviour |
| Container scan | Trivy | Vulnerabilities in the built sample image |

## Semgrep SAST lab

The `security_lab/` directory contains isolated, intentionally vulnerable code specimens and safer comparisons. The vulnerable functions are **never imported or executed**; Semgrep analyzes them as source text.

| Rule ID | Demonstrated risk | Safer comparison |
|---|---|---|
| `python-dangerous-eval` | Dynamic code evaluation (CWE-95) | `ast.literal_eval` for literal-only parsing |
| `python-shell-true` | Shell command injection risk (CWE-78) | Argument list with `shell=False` |
| `python-unsafe-pickle` | Untrusted deserialization (CWE-502) | JSON for data-only serialization |
| `python-weak-md5` | Risky cryptographic algorithm (CWE-327) | SHA-256 where a cryptographic hash is needed |

### Run the SAST lab locally

Requirements: Python 3.11+ and Semgrep CLI.

```bash
python -m pip install semgrep==1.189.0
python scripts/verify_semgrep_lab.py
```

The verifier confirms that all four custom rules detect the vulnerable fixture and that the safer comparison fixture does not trigger those rules.

Read [the SAST lab guide](security_lab/README.md) for details. These custom rules are focused teaching examples, not a complete security policy. Findings require application-context review.

## Repository layout

```text
.
├── .github/workflows/security-scan.yml
├── .semgrep/rules.yml
├── app/
├── tests/
├── scripts/verify_semgrep_lab.py
├── security_lab/
│   ├── vulnerable_examples.py
│   └── fixed_examples.py
├── docs/
├── Dockerfile
├── requirements.txt
├── pytest.ini
└── README.md
```

## Run the sample application

Requirements: Python 3.11+ and Docker (only for container steps).

```bash
python -m venv .venv
source .venv/bin/activate
python -m pip install --upgrade pip
pip install -r requirements.txt
python -m pytest -q
python -m app.main
```

Then open `http://localhost:8000/health`.

Build and run the container:

```bash
docker build -t devsecops-demo:local .
docker run --rm -p 8000:8000 devsecops-demo:local
```

## CI workflow

The workflow runs on pushes and pull requests to `main`, and can also be started manually. It uploads supported SARIF results to GitHub Code Scanning when repository permissions and plan support allow it.

The SAST job validates both positive detection (unsafe examples are found) and negative detection (safer examples are not flagged by these custom rules). Scanner findings are report-first at this stage; severity-based build gates are a later phase.

Third-party GitHub Actions are pinned to full commit SHAs. Review action updates and pin changes as part of normal maintenance.

## Understanding findings

- A scanner finding is a lead for investigation, not automatically a confirmed exploitable vulnerability.
- Validate reachability, input control, runtime context, severity, and compensating controls.
- Fix findings in code or dependencies, then rerun the pipeline.
- Keep secrets out of source control. Use GitHub Actions secrets or an external secret manager for real credentials.

## Roadmap

- [x] Add a minimal Python application and unit tests
- [x] Add GitHub Actions security workflow
- [x] Add Semgrep, Gitleaks and Trivy checks
- [x] Add isolated Semgrep vulnerable fixtures and safer comparisons
- [x] Add automated positive/negative SAST validation
- [ ] Add risk-based gating and documented severity thresholds
- [ ] Add sample findings and remediation report

## License

MIT. See [LICENSE](LICENSE).

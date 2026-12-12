# DevSecOps Security Pipeline

[![Security Pipeline](https://github.com/mailbkumar30/devsecops-security-pipeline/actions/workflows/security-scan.yml/badge.svg)](https://github.com/mailbkumar30/devsecops-security-pipeline/actions/workflows/security-scan.yml)
![Python](https://img.shields.io/badge/Python-3.11%2B-blue)
![GitHub Actions](https://img.shields.io/badge/CI-GitHub_Actions-2088FF?logo=githubactions&logoColor=white)
![License](https://img.shields.io/badge/License-MIT-green)

An educational DevSecOps project demonstrating how automated security checks can be integrated into a CI workflow. The pipeline runs static analysis, secret detection, dependency scanning, tests, and a container image scan.

> **Scope:** This is a demonstration lab. It is not a claim of production certification or a replacement for a risk-based security review. Do not commit real credentials or scan systems you do not own or have permission to test.

## Architecture

```mermaid
flowchart TD
    A[Developer push / pull request] --> B[GitHub Actions]
    B --> C[Python tests]
    B --> D[Semgrep SAST]
    B --> E[Gitleaks secret scan]
    B --> F[Trivy filesystem scan]
    C --> G[Workflow result]
    D --> G
    E --> G
    F --> G
    G --> H[Upload SARIF / scan reports]
```

## Security controls

| Control | Tool | What it checks |
|---|---|---|
| SAST | Semgrep | Static code patterns in the Python sample |
| Secret detection | Gitleaks | Credentials accidentally committed to Git history |
| Dependency / filesystem scan | Trivy | Known vulnerabilities and misconfigurations in the repository |
| Unit tests | pytest | Expected application behaviour |
| Container scan | Trivy | Vulnerabilities in the built sample image |

## Repository layout

```text
.
├── .github/workflows/security-scan.yml
├── app/
│   └── main.py
├── tests/
│   └── test_main.py
├── docs/
│   ├── architecture.md
│   └── security-policy.md
├── .semgrep/
│   └── rules.yml
├── .gitleaks.toml
├── .dockerignore
├── Dockerfile
├── requirements.txt
└── README.md
```

## Run locally

Requirements: Python 3.11+ and Docker (only for the container steps).

```bash
python -m venv .venv
source .venv/bin/activate
python -m pip install --upgrade pip
pip install -r requirements.txt
pytest -q
python -m app.main
```

Build and run the container:

```bash
docker build -t devsecops-demo:local .
docker run --rm -p 8000:8000 devsecops-demo:local
```

Then open `http://localhost:8000/health`.

## CI workflow

The workflow runs on pushes and pull requests to `main`, and can also be started manually. It creates scan reports and uploads supported SARIF results to GitHub Code Scanning when repository permissions and GitHub plan support allow it.

The workflow uses least-privilege permissions for the jobs that need them. Review and pin third-party actions to full commit SHAs before adopting this pattern in a production environment.

## Understanding findings

- A scanner finding is a lead for investigation, not automatically a confirmed exploitable vulnerability.
- Validate reachability, input control, runtime context, severity, and compensating controls.
- Fix findings in code or dependencies, then rerun the pipeline.
- Keep secrets out of source control. Use GitHub Actions secrets or an external secret manager for real credentials.

## Safe test cases

The initial sample app is intentionally minimal and secure. Extend the lab with isolated test fixtures to demonstrate insecure patterns. Use dummy values only; never add real API keys, tokens, passwords, or private keys to test files or Git history.

## Roadmap

- [x] Add a minimal Python application and unit tests
- [x] Add GitHub Actions security workflow
- [x] Add Semgrep, Gitleaks and Trivy checks
- [ ] Add isolated vulnerable fixtures and remediation examples
- [ ] Add risk-based gating and documented severity policy
- [ ] Add example findings and remediation report

## License

MIT. See [LICENSE](LICENSE).

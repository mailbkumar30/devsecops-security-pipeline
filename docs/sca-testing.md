# Software Composition Analysis (SCA)

## Objective

Phase 7 adds third-party dependency security checks. SCA inventories packages, resolves direct and transitive Python dependencies, checks known vulnerability advisories, and creates a Software Bill of Materials (SBOM).

## Tools

| Tool | Purpose |
|---|---|
| pip-audit 2.10.1 | Audit Python requirements and transitive packages against OSV advisories |
| CycloneDX Python 7.6.0 | Generate a CycloneDX JSON SBOM from the installed application environment |
| GitHub Dependency Review v5 | Review dependency changes introduced by pull requests |
| Dependabot | Weekly update proposals for Python packages and GitHub Actions |

## CI sequence

1. Create an application virtual environment and install normal requirements.
2. Install SCA tools in a separate virtual environment so scanner packages are excluded from the application SBOM.
3. Generate a CycloneDX 1.6 JSON SBOM from the application environment.
4. Run pip-audit against requirements.txt using OSV. Any known vulnerability in the application dependency tree fails the SCA job.
5. Audit a separate known-vulnerable fixture and require detection of CVE-2021-33503 in urllib3 1.26.4.
6. Generate Markdown/JSON SCA reports and upload the SBOM and raw audit outputs.
7. On pull requests, GitHub Dependency Review checks introduced dependencies.
8. Dependabot proposes weekly updates for Python and GitHub Actions dependencies.

## Known-vulnerable fixture

The isolated fixture is security_lab/sca-vulnerable-requirements.txt:

    urllib3==1.26.4

OSV records CVE-2021-33503 as affecting urllib3 before 1.26.5. Version 1.26.5 is the fixed version.

The first application audit also identified CVE-2025-71176 in pytest 8.4.2. The project requirement was raised to pytest 9.0.3 or later, the first fixed release. The CI gate remains enabled so future vulnerable resolutions are blocked.

Advisory: https://osv.dev/vulnerability/CVE-2021-33503

The old version is never installed into the application's environment.

## Local execution

    python -m venv .sca-app
    .sca-app/bin/python -m pip install -r requirements.txt
    python -m venv .sca-tools
    .sca-tools/bin/python -m pip install pip-audit==2.10.1 cyclonedx-bom==7.6.0

    mkdir -p reports/sca
    .sca-tools/bin/cyclonedx-py environment .sca-app --spec-version 1.6 --output-format JSON --output-file reports/sca/sbom.cdx.json --output-reproducible
    .sca-tools/bin/pip-audit --requirement requirements.txt --vulnerability-service osv --format json --output reports/sca/pip-audit.json --progress-spinner off

    python scripts/verify_sca_fixture.py --pip-audit .sca-tools/bin/pip-audit --requirements security_lab/sca-vulnerable-requirements.txt --report reports/sca/fixture-audit.json --verification reports/sca/fixture-verification.json

## Policy

- Block CI when any known vulnerability is found in the application dependency tree.
- Pass fixture verification only when CVE-2021-33503 is detected in urllib3 1.26.4.
- Do not suppress or automatically fix vulnerabilities without review.
- Review advisory details, usage, exploitability, and fixed versions before updating.
- Keep scanner tooling outside the application's SBOM.
- A clean audit is not a guarantee that dependencies are vulnerability-free.

## Current scope

requirements.txt currently contains pytest as the direct dependency. pip-audit resolves and checks its transitive dependency tree. The project does not yet declare a third-party application framework or database client in this manifest. GitHub Actions dependencies are monitored separately by Dependabot and pull-request Dependency Review.


Additional advisory: https://github.com/advisories/GHSA-6w46-j5rx-g56g

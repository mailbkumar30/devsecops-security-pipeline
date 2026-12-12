# Container Vulnerability Remediation

## Objective

Phase 9 takes the Phase 8 container scan findings through a remediation and verification cycle:

1. Preserve the pre-remediation Trivy report as a historical baseline.
2. Replace the Python build image with a minimal Debian runtime and install only the system Python interpreter.
3. Build the image using a freshly pulled base image.
4. Start the image and verify its health endpoint.
5. Scan the rebuilt image and regenerate its CycloneDX SBOM.
6. Compare current findings against the baseline and publish before/after evidence.

## Baseline evidence

The baseline was generated from the Trivy report for commit `4c6337cbb465bb659421c8d1359b36a44fa5da41`, captured on 2026-12-12. It identified Debian 13.8 (Trixie), bundled pip 25.0.1 and setuptools 70.3.0.

| Severity | Baseline findings |
|---|---:|
| Critical | 0 |
| High | 56 |
| Medium | 89 |
| Low | 90 |
| Unknown | 17 |
| **Total** | **252** |

The 252 findings comprised 246 OS-package findings and 6 Python package findings. All six language findings were associated with pip 25.0.1. Subsequent scans also exposed setuptools 70.3.0 from the Python base image (CVE-2025-47273). Deleting files in a later image layer did not remove the package from Trivy's layer-aware inventory. The runtime was therefore changed to Debian Trixie with Debian's system Python package and no pip/setuptools installation. The saved baseline remains unchanged and is not regenerated automatically.

## Remediation changes

The Dockerfile now:

- Uses the official `debian:trixie-slim` base image.
- Refreshes and upgrades Debian packages, then installs `python3` and `passwd` using `--no-install-recommends`.
- Uses Debian Trixie's Python 3.13 series. Debian's default `python3` package is separate from `python3-pip`; the Docker build installs only `python3` (not `python3-pip` or `python3-venv`) using `--no-install-recommends`. The application uses only the standard library, so it does not need pip, setuptools, wheels, or a Python package environment. See [Debian's Trixie python3 package](https://packages.debian.org/trixie/python3).
- Keeps the runtime image free of pip and setuptools. The comparison verifies both absences using the CycloneDX SBOM, not only the vulnerability report.
- Retains the non-root `app` user.



The CI build uses `docker build --pull` so the build checks the current base-image tag rather than silently reusing a locally cached base. This improves freshness, but the tag is still mutable; digest pinning and automated base-image update review belong to the later supply-chain phase.

Official references:
- [Docker build best practices](https://docs.docker.com/build/building/best-practices/)
- [Official Debian Trixie slim image](https://hub.docker.com/_/debian/tags?name=trixie-slim)
- [Debian Trixie Python 3 package](https://packages.debian.org/trixie/python3)
- [CVE-2025-47273 advisory and fixed version](https://github.com/advisories/GHSA-5rjg-fvgr-3xxf)
- [Debian stable package updates](https://www.debian.org/doc/manuals/debian-faq/getting-debian)

## Verification policy

The comparison policy is defined in `security/container-remediation-policy.json`.

CI blocks this container job when:
- A new Critical finding appears.
- A new High finding appears.
- The combined Critical/High finding count increases.
- The total finding count does not decrease.
- pip or setuptools appears in the runtime CycloneDX SBOM, or either package has vulnerability findings.

The comparison identity is `VulnerabilityID + package + package class + package type`. Installed version and image target are excluded so an upgraded package carrying the same advisory remains classified as persistent rather than being incorrectly counted as a new issue. The saved baseline captures the full set of 56 original High/Critical identities and the six pip advisories; the current scan is compared against these identities, while runtime pip/setuptools absence is independently verified from CycloneDX components.

This policy does not require the image to reach zero findings. Remaining findings need triage; a new advisory can also appear when Trivy's vulnerability database is updated.

The baseline is historical evidence. Replacing it requires a reviewed change that records why the new image is an appropriate comparison point.

## CI sequence

1. Build with `docker build --pull`.
2. Run the application container and verify `GET /health`.
3. Run the existing Trivy SARIF scan and upload supported findings to GitHub Code Scanning.
4. Generate the full Trivy JSON vulnerability report for OS and language packages.
5. Generate a CycloneDX image SBOM.
6. Generate the Phase 8 container assessment.
7. Compare the current report with the saved pre-remediation baseline.
8. Upload scan, SBOM, assessment, and before/after comparison evidence as `container-image-sca-assessment`.

## Local execution

```bash
docker build --pull -t devsecops-demo:local .
docker run -d --rm --name devsecops-demo-test -p 127.0.0.1:8000:8000 devsecops-demo:local
curl --fail http://127.0.0.1:8000/health
docker stop devsecops-demo-test
```

Run Trivy scans using the commands in [container-image-sca.md](container-image-sca.md), then compare:

```bash
python scripts/compare_container_scans.py \
  --baseline security/container-scan-baseline.json \
  --current reports/container/trivy-image.json \
  --sbom reports/container/image-sbom.cdx.json \
  --policy security/container-remediation-policy.json \
  --output-dir reports/container
```

Run comparison tests:

```bash
python -m pytest -q tests/test_container_scan_comparison.py
```

## Scope and limitations

- This phase remediates the demonstration image only.
- A package update is not proof that every advisory is fixed; the new Trivy report is authoritative for the scan time.
- The runtime smoke test checks service startup and the health endpoint, not production readiness.
- Container remediation checks are separate from the custom Semgrep release gate.
- The pipeline still lacks a unified multi-scanner release decision, deployment workflow, artifact signing/provenance, and runtime monitoring.

# Container Vulnerability Remediation

## Objective

Phase 9 takes the Phase 8 container scan findings through a remediation and verification cycle:

1. Preserve the pre-remediation Trivy report as a historical baseline.
2. Update the Python base-image distribution packages and bundled pip.
3. Build the image using a freshly pulled base image.
4. Start the image and verify its health endpoint.
5. Scan the rebuilt image and regenerate its CycloneDX SBOM.
6. Compare current findings against the baseline and publish before/after evidence.

## Baseline evidence

The baseline was generated from the Trivy report for commit `4c6337cbb465bb659421c8d1359b36a44fa5da41`, captured on 2026-12-12. It identified Debian 13.8 (Trixie) and bundled pip 25.0.1.

| Severity | Baseline findings |
|---|---:|
| Critical | 0 |
| High | 56 |
| Medium | 89 |
| Low | 90 |
| Unknown | 17 |
| **Total** | **252** |

The 252 findings comprised 246 OS-package findings and 6 Python package findings. All six language findings were associated with pip 25.0.1. The first post-remediation scan also identified CVE-2025-47273 in bundled setuptools 70.3.0, a High-severity path-traversal issue fixed in 78.1.1 and later. Because the demo application uses only the Python standard library, setuptools is not needed at runtime. The final remediation removes the setuptools package and its `.dist-info`/`.egg-info` metadata from `/usr/local/lib` and `/usr/lib`; the Docker build asserts that no setuptools paths remain. The baseline is stored in `security/container-scan-baseline.json` and is not regenerated automatically.

## Remediation changes

The Dockerfile now:

- Uses the explicit `python:3.12-slim-trixie` base-image tag to make the Debian distribution choice clear.
- Runs `apt-get update` followed by `apt-get upgrade --with-new-pkgs` to apply available Debian package updates from the configured Trixie repositories.
- Removes apt package indexes in the same layer.
- Upgrades bundled pip to the explicitly selected `26.3.1` release without retaining the download cache.
- Removes setuptools entirely from the runtime image, including its package directory and `.dist-info`/`.egg-info` metadata, because the application uses only the Python standard library. The build fails if any setuptools paths remain.
- Retains the non-root `app` user.

The CI build uses `docker build --pull` so the build checks the current base-image tag rather than silently reusing a locally cached base. This improves freshness, but the tag is still mutable; digest pinning and automated base-image update review belong to the later supply-chain phase.

Official references:
- [Docker build best practices](https://docs.docker.com/build/building/best-practices/)
- [Python 3.12 slim Trixie image definition](https://github.com/docker-library/python/tree/master/3.12/slim-trixie)
- [pip release history](https://pypi.org/project/pip/)
- [CVE-2025-47273 advisory and fixed version](https://github.com/advisories/GHSA-5rjg-fvgr-3xxf)
- [Debian stable package updates](https://www.debian.org/doc/manuals/debian-faq/getting-debian)

## Verification policy

The comparison policy is defined in `security/container-remediation-policy.json`.

CI blocks this container job when:
- A new Critical finding appears.
- A new High finding appears.
- The combined Critical/High finding count increases.
- The total finding count does not decrease.
- The bundled pip still has known vulnerability findings, or setuptools is detected in the runtime image.

The comparison identity is `VulnerabilityID + package + package class + package type`. Installed version and image target are excluded so an upgraded package carrying the same advisory remains classified as persistent rather than being incorrectly counted as a new issue. The saved baseline captures the full set of 56 original High/Critical identities and the six pip advisories; the current scan is additionally checked for pip and setuptools findings.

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

# Container Image SCA and SBOM

## Objective

Phase 8 extends the existing Trivy image scan with a full vulnerability report and a CycloneDX Software Bill of Materials (SBOM). It inventories both operating-system packages and language-specific packages found in the built Docker image.

This is distinct from Phase 7: Phase 7 audits the Python dependency manifest and virtual environment; Phase 8 evaluates the complete built image, including its base operating system and packaged libraries.

## Tools and outputs

| Output | Tool / format | Purpose |
|---|---|---|
| Existing image SARIF | Trivy + SARIF | Upload selected HIGH/CRITICAL image findings to GitHub Code Scanning |
| Vulnerability report | Trivy JSON | Preserve findings across UNKNOWN, LOW, MEDIUM, HIGH, and CRITICAL severities |
| Image inventory | CycloneDX JSON | Record components included in the built image |
| Assessment | Project Python script | Summarize image metadata, SBOM component count, findings, severity, and package class |

Trivy supports CycloneDX output for container images and can include vulnerability data when vulnerability scanning is explicitly enabled. This pipeline keeps the component SBOM and detailed Trivy JSON vulnerability report as separate evidence files. See the [Trivy SBOM documentation](https://trivy.dev/docs/latest/supply-chain/sbom/) and [Trivy reporting documentation](https://trivy.dev/docs/latest/guide/configuration/reporting/).

## CI sequence

1. Build the demo Docker image using the current commit SHA as its tag.
2. Run the existing Trivy SARIF scan and upload its findings to GitHub Code Scanning.
3. Run a full Trivy image vulnerability scan in JSON format for OS and language packages, without filtering the report by severity.
4. Generate a CycloneDX JSON SBOM for the same image.
5. Validate both inputs and produce Markdown/JSON assessment reports.
6. Upload all container evidence as the `container-image-sca-assessment` workflow artifact.

The report generator deduplicates identical findings by advisory, package, installed version, target, and package type. It reports severity counts and separates operating-system package findings from language-package findings using Trivy's result class.

## Policy

The policy is defined in `security/container-sca-policy.json`.

- Missing or malformed scan evidence fails report generation.
- The SBOM must be CycloneDX JSON and contain at least one component.
- The detailed report preserves all reported severity levels.
- The Phase 8 container assessment is descriptive/report-only; it preserves findings for review and does not itself fail solely because a vulnerability appears.
- Phase 9 adds a separate container remediation comparison that can fail the container job when the baseline comparison or runtime SBOM checks do not pass.
- Container findings are not aggregated into the custom Semgrep release gate. The container-specific remediation comparison remains a separate policy check.
- Do not suppress findings merely to make a report appear clean. Triage package identity, installed version, reachability, exploitability, available fixes, and operational impact.

A report with zero known vulnerabilities is not proof that the image is vulnerability-free. Scanner databases and advisory coverage change over time.

## Local execution

Build an image first:

```bash
docker build -t devsecops-demo:local .
```

Run Trivy (install the Trivy CLI separately):

```bash
mkdir -p reports/container

trivy image --scanners vuln --vuln-type os,library \
  --severity UNKNOWN,LOW,MEDIUM,HIGH,CRITICAL \
  --format json --output reports/container/trivy-image.json \
  devsecops-demo:local

trivy image --format cyclonedx \
  --output reports/container/image-sbom.cdx.json \
  devsecops-demo:local

python scripts/generate_container_assessment.py \
  --scan-report reports/container/trivy-image.json \
  --sbom reports/container/image-sbom.cdx.json \
  --image-ref devsecops-demo:local \
  --output-dir reports/container
```

Run the report-generator tests:

```bash
python -m pytest -q tests/test_container_assessment.py
```

## Scope and limitations

- The target is the repository's demonstration image, not a production image or registry.
- Image contents depend on the base-image tag and package repositories at build time.
- Trivy reports known advisories represented in its vulnerability database; results can change as databases are updated.
- The CycloneDX document is an inventory, not a proof of component safety.
- This phase does not sign the SBOM, attest image provenance, scan a deployed workload, or enforce a container release gate.
- The existing Trivy SARIF upload remains independent from the new JSON/SBOM artifact.

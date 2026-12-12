from __future__ import annotations

import argparse
import json
import sys
from collections import Counter
from datetime import datetime, timezone
from pathlib import Path
from typing import Any


SEVERITIES = ("CRITICAL", "HIGH", "MEDIUM", "LOW", "UNKNOWN")


def _clean(value: Any, fallback: str = "unknown") -> str:
    if value is None:
        return fallback
    text = str(value).strip()
    return text or fallback


def parse_trivy_findings(report: Any) -> list[dict[str, str]]:
    if not isinstance(report, dict):
        raise ValueError("Trivy report must be a JSON object.")
    results = report.get("Results")
    if not isinstance(results, list):
        raise ValueError("Trivy report must contain a Results array.")

    findings: dict[tuple[str, str, str, str, str], dict[str, str]] = {}
    for result in results:
        if not isinstance(result, dict):
            continue
        target = _clean(result.get("Target"))
        package_class = _clean(result.get("Class"))
        package_type = _clean(result.get("Type"))
        vulnerabilities = result.get("Vulnerabilities") or []
        if not isinstance(vulnerabilities, list):
            continue

        for vulnerability in vulnerabilities:
            if not isinstance(vulnerability, dict):
                continue
            finding = {
                "id": _clean(vulnerability.get("VulnerabilityID")),
                "severity": _clean(vulnerability.get("Severity"), "UNKNOWN").upper(),
                "package": _clean(vulnerability.get("PkgName")),
                "installed_version": _clean(vulnerability.get("InstalledVersion")),
                "fixed_version": _clean(vulnerability.get("FixedVersion"), "Not provided"),
                "title": _clean(vulnerability.get("Title"), ""),
                "primary_url": _clean(vulnerability.get("PrimaryURL"), ""),
                "target": target,
                "package_class": package_class,
                "package_type": package_type,
            }
            if finding["severity"] not in SEVERITIES:
                finding["severity"] = "UNKNOWN"
            key = (
                finding["id"],
                finding["package"],
                finding["installed_version"],
                finding["target"],
                finding["package_type"],
            )
            findings[key] = finding

    return sorted(
        findings.values(),
        key=lambda item: (
            SEVERITIES.index(item["severity"]),
            item["package"].lower(),
            item["id"],
        ),
    )


def build_assessment(
    scan_report: Any,
    sbom: Any,
    image_ref: str,
) -> dict[str, Any]:
    if not isinstance(scan_report, dict):
        raise ValueError("Trivy vulnerability report must be a JSON object.")
    if not isinstance(scan_report.get("Results"), list):
        raise ValueError("Trivy vulnerability report is missing Results.")
    if not isinstance(sbom, dict) or sbom.get("bomFormat") != "CycloneDX":
        raise ValueError("SBOM must be a CycloneDX JSON document.")
    components = sbom.get("components")
    if not isinstance(components, list) or not components:
        raise ValueError("CycloneDX SBOM must contain at least one component.")

    findings = parse_trivy_findings(scan_report)
    severity_counts = Counter(item["severity"] for item in findings)
    class_counts = Counter(
        item["package_class"] for item in findings
    )
    metadata = scan_report.get("Metadata") or {}
    os_metadata = metadata.get("OS") or {}
    image_config = metadata.get("ImageConfig") or {}
    if not isinstance(image_config, dict):
        image_config = {}
    image_metadata = {
        "artifact_name": _clean(scan_report.get("ArtifactName"), image_ref),
        "artifact_type": _clean(scan_report.get("ArtifactType")),
        "image_id": _clean(metadata.get("ImageID"), ""),
        "architecture": _clean(image_config.get("architecture"), ""),
        "os_family": _clean(os_metadata.get("Family"), ""),
        "os_name": _clean(os_metadata.get("Name"), ""),
    }
    vulnerability_count = len(findings)
    return {
        "status": "REPORT_GENERATED",
        "review_status": "REVIEW_REQUIRED" if vulnerability_count else "NO_KNOWN_VULNERABILITIES",
        "image": image_metadata,
        "requested_image_ref": image_ref,
        "sbom": {
            "format": sbom.get("bomFormat"),
            "spec_version": _clean(sbom.get("specVersion")),
            "component_count": len(components),
        },
        "summary": {
            "vulnerability_count": vulnerability_count,
            "severity_counts": {severity: severity_counts.get(severity, 0) for severity in SEVERITIES},
            "findings_by_package_class": dict(sorted(class_counts.items())),
        },
        "findings": findings,
        "policy": {
            "scanner": "Trivy",
            "vulnerability_types": ["OS packages", "language-specific packages"],
            "reported_severities": list(SEVERITIES),
            "sbom_format": "CycloneDX JSON",
            "enforcement": "report_only",
            "note": (
                "This job inventories and reports image vulnerabilities. Findings require triage; "
                "they are not currently wired into the custom Semgrep release gate."
            ),
        },
    }


def _markdown_cell(value: Any) -> str:
    return str(value).replace("|", "\\|").replace("\r", " ").replace("\n", " ")


def write_reports(output_dir: Path, assessment: dict[str, Any]) -> tuple[Path, Path]:
    output_dir.mkdir(parents=True, exist_ok=True)
    generated = datetime.now(timezone.utc).isoformat()
    report = {
        "report_title": "Container Image SCA and SBOM Assessment",
        "schema_version": "1.0",
        "generated_at_utc": generated,
        "repository": "mailbkumar30/devsecops-security-pipeline",
        **assessment,
    }
    json_path = output_dir / "container-assessment.json"
    markdown_path = output_dir / "container-assessment.md"
    json_path.write_text(
        json.dumps(report, indent=2, sort_keys=True) + "\n",
        encoding="utf-8",
    )

    summary = report["summary"]
    sbom = report["sbom"]
    image = report["image"]
    lines = [
        "# Container Image SCA and SBOM Assessment",
        "",
        f"- Generated (UTC): {generated}",
        f"- Report status: **{report['status']}**",
        f"- Vulnerability review: **{report['review_status']}**",
        f"- Image: `{report['requested_image_ref']}`",
        f"- Trivy artifact: `{image['artifact_name']}`",
        f"- Operating system: {image['os_name'] or 'Not identified'} ({image['os_family'] or 'family unknown'})",
        f"- Architecture: {image['architecture'] or 'Not identified'}",
        "",
        "## Image inventory",
        "",
        f"- SBOM format: **{sbom['format']} {sbom['spec_version']}**",
        f"- SBOM components: **{sbom['component_count']}**",
        "",
        "## Vulnerability summary",
        "",
        f"- Total unique findings: **{summary['vulnerability_count']}**",
        "",
        "| Severity | Findings |",
        "|---|---:|",
    ]
    for severity in SEVERITIES:
        lines.append(f"| {severity} | {summary['severity_counts'][severity]} |")
    lines.extend([
        "",
        "### Finding package classes",
        "",
        "| Package class | Findings |",
        "|---|---:|",
    ])
    for package_class, count in summary["findings_by_package_class"].items():
        lines.append(f"| {_markdown_cell(package_class)} | {count} |")
    if not summary["findings_by_package_class"]:
        lines.append("| None | 0 |")
    lines.extend([
        "",
        "## Finding details",
        "",
        "| Severity | Advisory | Package | Installed | Fixed in | Package class | Target |",
        "|---|---|---|---|---|---|---|",
    ])
    if report["findings"]:
        for finding in report["findings"]:
            advisory = _markdown_cell(finding["id"])
            if finding["primary_url"]:
                advisory = f"[{advisory}]({_markdown_cell(finding['primary_url'])})"
            row = [
                _markdown_cell(finding["severity"]),
                advisory,
                _markdown_cell(finding["package"]),
                _markdown_cell(finding["installed_version"]),
                _markdown_cell(finding["fixed_version"]),
                _markdown_cell(finding["package_class"]),
                _markdown_cell(finding["target"]),
            ]
            lines.append("| " + " | ".join(row) + " |")
    else:
        lines.append("| — | No known vulnerabilities reported | — | — | — | — | — |")
    lines.extend([
        "",
        "## Interpretation and policy",
        "",
        "- Trivy scans both operating-system packages and language-specific packages found in the built image.",
        "- The CycloneDX SBOM is a package inventory; the separate Trivy JSON report is the vulnerability assessment.",
        "- The report records all configured severities, including UNKNOWN, and deduplicates identical package/advisory/target findings.",
        "- Any reported finding requires triage for reachability, exploitability, availability of a fix, and operational impact.",
        "- This phase is report-only. It does not modify the existing Semgrep release gate or automatically fail the pipeline because a vulnerability is present.",
        "- A clean scan indicates no known advisory matched at scan time; it does not prove the image is vulnerability-free.",
        "",
    ])
    markdown_path.write_text("\n".join(lines), encoding="utf-8")
    return json_path, markdown_path


def main() -> int:
    parser = argparse.ArgumentParser(
        description="Summarize Trivy container findings and a CycloneDX image SBOM."
    )
    parser.add_argument("--scan-report", type=Path, required=True)
    parser.add_argument("--sbom", type=Path, required=True)
    parser.add_argument("--image-ref", required=True)
    parser.add_argument("--output-dir", type=Path, default=Path("reports/container"))
    args = parser.parse_args()

    try:
        scan_report = json.loads(args.scan_report.read_text(encoding="utf-8"))
        sbom = json.loads(args.sbom.read_text(encoding="utf-8"))
        assessment = build_assessment(scan_report, sbom, args.image_ref)
        json_path, markdown_path = write_reports(args.output_dir, assessment)
    except (OSError, json.JSONDecodeError, ValueError, TypeError, KeyError) as error:
        print(f"Unable to generate container assessment: {error}", file=sys.stderr)
        return 2

    print(
        f"Container assessment generated: {assessment['review_status']} | "
        f"{assessment['summary']['vulnerability_count']} findings | "
        f"{assessment['sbom']['component_count']} SBOM components"
    )
    print(f"JSON report: {json_path}")
    print(f"Markdown report: {markdown_path}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

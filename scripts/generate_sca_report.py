from __future__ import annotations

import argparse
import json
import sys
from datetime import datetime, timezone
from pathlib import Path
from typing import Any


def dependency_entries(report: Any) -> list[dict[str, Any]]:
    if isinstance(report, list):
        return [item for item in report if isinstance(item, dict)]
    if isinstance(report, dict):
        values = report.get("dependencies", [])
        if isinstance(values, list):
            return [item for item in values if isinstance(item, dict)]
    return []


def summarize_audit(report: Any) -> dict[str, Any]:
    entries = dependency_entries(report)
    findings = []
    for dependency in entries:
        for vulnerability in dependency.get("vulns", []) or []:
            if isinstance(vulnerability, dict):
                findings.append({
                    "package": str(dependency.get("name", "unknown")),
                    "version": str(dependency.get("version", "unknown")),
                    "id": str(vulnerability.get("id", "unknown")),
                    "aliases": [str(item) for item in vulnerability.get("aliases", []) or []],
                    "fix_versions": [str(item) for item in vulnerability.get("fix_versions", []) or []],
                })
    return {
        "dependency_count": len(entries),
        "vulnerability_count": len(findings),
        "findings": findings,
    }


def build_assessment(audit: Any, sbom: dict[str, Any], fixture: dict[str, Any]) -> dict[str, Any]:
    audit_summary = summarize_audit(audit)
    components = sbom.get("components", []) or []
    metadata = sbom.get("metadata", {}) or {}
    component_count = len(components) + (
        1 if isinstance(metadata.get("component"), dict) else 0
    )
    fixture_pass = fixture.get("status") == "PASS" and fixture.get("detected") is True
    checks = {
        "application_dependencies_have_no_known_vulnerabilities": audit_summary["vulnerability_count"] == 0,
        "cyclonedx_sbom_contains_components": component_count > 0,
        "known_vulnerable_fixture_is_detected": fixture_pass,
    }
    return {
        "status": "PASS" if all(checks.values()) else "FAIL",
        "checks": checks,
        "scan_target": "requirements.txt",
        "vulnerability_service": "OSV",
        "scanner": "pip-audit 2.10.1",
        "sbom": {
            "bom_format": sbom.get("bomFormat", "unknown"),
            "spec_version": sbom.get("specVersion", "unknown"),
            "component_count": component_count,
        },
        "audit": audit_summary,
        "fixture_verification": fixture,
        "policy": "Block the application audit on any known vulnerability; pass the fixture only when CVE-2021-33503 is detected in urllib3==1.26.4.",
    }


def write_reports(output_dir: Path, assessment: dict[str, Any]) -> tuple[Path, Path]:
    output_dir.mkdir(parents=True, exist_ok=True)
    generated = datetime.now(timezone.utc).isoformat()
    report = {
        "report_title": "Software Composition Analysis Assessment",
        "schema_version": "1.0",
        "generated_at_utc": generated,
        "repository": "mailbkumar30/devsecops-security-pipeline",
        **assessment,
    }
    json_path = output_dir / "sca-assessment.json"
    markdown_path = output_dir / "sca-assessment.md"
    json_path.write_text(json.dumps(report, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    lines = [
        "# Software Composition Analysis Assessment",
        "",
        f"- Generated (UTC): {generated}",
        f"- Verification: **{report['status']}**",
        f"- Manifest: requirements.txt",
        f"- Vulnerability source: OSV",
        "",
        "## Application dependency audit",
        "",
        f"- Resolved dependencies: **{report['audit']['dependency_count']}**",
        f"- Known vulnerabilities: **{report['audit']['vulnerability_count']}**",
        f"- Decision: **{'PASS' if report['checks']['application_dependencies_have_no_known_vulnerabilities'] else 'BLOCK'}**",
        "",
        "## CycloneDX SBOM",
        "",
        f"- Specification: **{report['sbom']['spec_version']}**",
        f"- Components: **{report['sbom']['component_count']}**",
        "",
        "## Known-vulnerable fixture",
        "",
        f"- Package: {report['fixture_verification']['expected_package']}=={report['fixture_verification']['expected_version']}",
        f"- Expected advisory: {report['fixture_verification']['expected_cve']}",
        f"- Detection: **{'confirmed' if report['fixture_verification']['detected'] else 'not confirmed'}**",
        "",
        "The old dependency exists only in security_lab/sca-vulnerable-requirements.txt. It is audited from the manifest and is never installed.",
        "",
        "## Policy checks",
        "",
    ]
    for name, passed in report["checks"].items():
        lines.append(f"- [{'x' if passed else ' '}] {name}")
    lines.extend([
        "",
        "## Scope and limitations",
        "",
        "- pip-audit resolves and audits the declared Python requirements, including transitive dependencies.",
        "- The SBOM is generated from the application virtual environment; SCA tooling is installed separately and excluded.",
        "- A clean result means no known advisory matched at scan time; it is not a guarantee that packages are vulnerability-free.",
        "- requirements.txt currently contains pytest as the direct dependency. The compact demo does not yet declare a third-party web framework or database client.",
        "- Dependabot and GitHub Dependency Review cover scheduled updates and dependency changes in pull requests.",
        "",
    ])
    markdown_path.write_text("\n".join(lines), encoding="utf-8")
    return json_path, markdown_path


def main() -> int:
    parser = argparse.ArgumentParser(description="Generate an SCA summary from audit and SBOM outputs.")
    parser.add_argument("--audit", type=Path, required=True)
    parser.add_argument("--sbom", type=Path, required=True)
    parser.add_argument("--fixture", type=Path, required=True)
    parser.add_argument("--output-dir", type=Path, default=Path("reports/sca"))
    args = parser.parse_args()
    try:
        audit = json.loads(args.audit.read_text(encoding="utf-8"))
        sbom = json.loads(args.sbom.read_text(encoding="utf-8"))
        fixture = json.loads(args.fixture.read_text(encoding="utf-8"))
        assessment = build_assessment(audit, sbom, fixture)
        json_path, md_path = write_reports(args.output_dir, assessment)
    except (OSError, json.JSONDecodeError, ValueError, TypeError, KeyError) as error:
        print(f"Unable to generate SCA assessment: {error}", file=sys.stderr)
        return 2
    for name, passed in assessment["checks"].items():
        print(f"{'PASS' if passed else 'FAIL'}: {name}")
    print(f"SCA assessment: {assessment['status']} | {assessment['audit']['dependency_count']} dependencies | {assessment['audit']['vulnerability_count']} findings")
    print(f"JSON report: {json_path}")
    print(f"Markdown report: {md_path}")
    return 0 if assessment["status"] == "PASS" else 1


if __name__ == "__main__":
    raise SystemExit(main())

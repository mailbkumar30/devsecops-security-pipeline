from __future__ import annotations

import argparse
import json
import sys
from collections import Counter
from datetime import datetime, timezone
from pathlib import Path
from typing import Any


SEVERITIES = ("CRITICAL", "HIGH", "MEDIUM", "LOW", "UNKNOWN")
BLOCKING = {"CRITICAL", "HIGH"}


def _text(value: Any, default: str = "unknown") -> str:
    if value is None:
        return default
    value = str(value).strip()
    return value or default


def _severity(value: Any) -> str:
    candidate = _text(value, "UNKNOWN").upper()
    return candidate if candidate in SEVERITIES else "UNKNOWN"


def identity(finding: dict[str, str]) -> tuple[str, str, str, str]:
    # Version and target are excluded so the same advisory remains identifiable
    # after a package update.
    return (
        finding["id"],
        finding["package"],
        finding["package_class"],
        finding["package_type"],
    )


def load_current_report(data: Any) -> dict[tuple[str, str, str, str], dict[str, str]]:
    if not isinstance(data, dict) or not isinstance(data.get("Results"), list):
        raise ValueError("Current Trivy report must contain a Results array.")
    findings: dict[tuple[str, str, str, str], dict[str, str]] = {}
    for result in data["Results"]:
        if not isinstance(result, dict):
            continue
        for vulnerability in result.get("Vulnerabilities") or []:
            if not isinstance(vulnerability, dict):
                continue
            item = {
                "id": _text(vulnerability.get("VulnerabilityID")),
                "package": _text(vulnerability.get("PkgName")),
                "package_class": _text(result.get("Class")),
                "package_type": _text(result.get("Type")),
                "severity": _severity(vulnerability.get("Severity")),
                "installed_version": _text(vulnerability.get("InstalledVersion")),
                "fixed_version": _text(vulnerability.get("FixedVersion"), "Not provided"),
                "target": _text(result.get("Target")),
                "primary_url": _text(vulnerability.get("PrimaryURL"), ""),
            }
            findings[identity(item)] = item
    return findings


def _baseline_high_critical(data: Any) -> set[tuple[str, str, str, str]]:
    if not isinstance(data, dict):
        raise ValueError("Baseline must be a JSON object.")
    rows = data.get("high_critical_findings")
    if not isinstance(rows, list):
        raise ValueError("Baseline must contain high_critical_findings.")
    keys: set[tuple[str, str, str, str]] = set()
    for row in rows:
        if not isinstance(row, list) or len(row) != 4:
            raise ValueError("Each baseline High/Critical finding must contain four fields.")
        keys.add(tuple(_text(value) for value in row))
    return keys


def _severity_counts(
    findings: dict[tuple[str, str, str, str], dict[str, str]],
) -> dict[str, int]:
    counts = Counter(item["severity"] for item in findings.values())
    return {severity: counts.get(severity, 0) for severity in SEVERITIES}


def _is_runtime_tool(component: dict[str, Any], tool: str) -> bool:
    name = _text(component.get("name"), "").lower().replace("_", "-")
    purl = _text(component.get("purl"), "").lower().split("@", 1)[0]
    accepted_names = {tool, f"python3-{tool}"}
    return (
        name in accepted_names
        or purl.endswith(f"/{tool}")
        or purl.endswith(f"/python3-{tool}")
    )


def load_runtime_inventory(sbom_data: Any) -> dict[str, Any]:
    if not isinstance(sbom_data, dict) or sbom_data.get("bomFormat") != "CycloneDX":
        raise ValueError("Runtime inventory must be a CycloneDX JSON document.")
    components = sbom_data.get("components")
    if not isinstance(components, list):
        raise ValueError("CycloneDX SBOM must contain a components array.")

    pip_components = [
        component for component in components
        if isinstance(component, dict) and _is_runtime_tool(component, "pip")
    ]
    setuptools_components = [
        component for component in components
        if isinstance(component, dict) and _is_runtime_tool(component, "setuptools")
    ]
    return {
        "component_count": len(components),
        "pip_components": [
            {"name": _text(item.get("name")), "version": _text(item.get("version"))}
            for item in pip_components
        ],
        "setuptools_components": [
            {"name": _text(item.get("name")), "version": _text(item.get("version"))}
            for item in setuptools_components
        ],
    }


def compare_scans(
    baseline_data: Any,
    current_data: Any,
    sbom_data: Any,
    policy: dict[str, Any],
) -> dict[str, Any]:
    if not isinstance(baseline_data, dict):
        raise ValueError("Baseline must be a JSON object.")
    baseline_total = int(baseline_data.get("finding_count", 0))
    baseline_severity = baseline_data.get("severity_counts")
    if baseline_total <= 0 or not isinstance(baseline_severity, dict):
        raise ValueError("Baseline must contain positive finding_count and severity_counts.")

    baseline_hc = _baseline_high_critical(baseline_data)
    current = load_current_report(current_data)
    inventory = load_runtime_inventory(sbom_data)
    current_severity = _severity_counts(current)
    current_hc = {
        key for key, item in current.items() if item["severity"] in BLOCKING
    }
    current_keys = set(current)
    new_hc = current_hc - baseline_hc
    resolved_hc = baseline_hc - current_keys
    persistent_hc = baseline_hc & current_keys

    baseline_pip = baseline_data.get("pip_findings", [])
    if not isinstance(baseline_pip, list):
        raise ValueError("Baseline pip_findings must be an array.")
    current_pip_findings = [
        item for item in current.values() if item["package"].lower() == "pip"
    ]
    current_setuptools_findings = [
        item for item in current.values() if item["package"].lower() == "setuptools"
    ]
    current_total = len(current)
    baseline_hc_count = len(baseline_hc)
    current_hc_count = len(current_hc)
    checks = {
        "total_findings_reduced": (
            not policy.get("require_total_findings_reduced", True)
            or current_total < baseline_total
        ),
        "no_new_critical_or_high_findings": (
            not policy.get("block_on_new_critical_or_high", True)
            or len(new_hc) == 0
        ),
        "critical_high_total_not_increased": (
            not policy.get("block_if_critical_high_total_increases", True)
            or current_hc_count <= baseline_hc_count
        ),
        "pip_absent_from_runtime_sbom": (
            not policy.get("require_pip_absent_from_runtime_sbom", True)
            or len(inventory["pip_components"]) == 0
        ),
        "setuptools_absent_from_runtime_sbom": (
            not policy.get("require_setuptools_absent_from_runtime_sbom", True)
            or len(inventory["setuptools_components"]) == 0
        ),
        "no_pip_vulnerability_findings": (
            not policy.get("require_no_pip_findings", True)
            or len(current_pip_findings) == 0
        ),
        "no_setuptools_vulnerability_findings": (
            not policy.get("require_no_setuptools_findings", True)
            or len(current_setuptools_findings) == 0
        ),
    }

    def key_record(key: tuple[str, str, str, str]) -> dict[str, str]:
        if key in current:
            return current[key]
        return {
            "id": key[0],
            "package": key[1],
            "package_class": key[2],
            "package_type": key[3],
        }

    return {
        "status": "PASS" if all(checks.values()) else "FAIL",
        "checks": checks,
        "baseline": {
            "name": baseline_data.get("baseline_name", "pre-remediation baseline"),
            "commit": baseline_data.get("baseline_commit", "unknown"),
            "image": baseline_data.get("baseline_image", "unknown"),
            "base_image": baseline_data.get("base_image", "unknown"),
            "scanned_at_utc": baseline_data.get("scanned_at_utc", "unknown"),
            "finding_count": baseline_total,
            "severity_counts": baseline_severity,
            "critical_high_count": baseline_hc_count,
            "pip_finding_count": len(baseline_pip),
        },
        "current": {
            "image": _text(current_data.get("ArtifactName"), "image not identified"),
            "finding_count": current_total,
            "severity_counts": current_severity,
            "critical_high_count": current_hc_count,
            "pip_vulnerability_count": len(current_pip_findings),
            "setuptools_vulnerability_count": len(current_setuptools_findings),
            "runtime_sbom_component_count": inventory["component_count"],
        },
        "runtime_inventory": inventory,
        "delta": {
            "net_finding_change": current_total - baseline_total,
            "net_finding_reduction": baseline_total - current_total,
            "resolved_high_critical_count": len(resolved_hc),
            "persistent_high_critical_count": len(persistent_hc),
            "introduced_high_critical_count": len(new_hc),
            "resolved_pip_finding_count": len(baseline_pip) - len(current_pip_findings),
        },
        "resolved_high_critical": [key_record(key) for key in sorted(resolved_hc)],
        "persistent_high_critical": [key_record(key) for key in sorted(persistent_hc)],
        "introduced_high_critical": [current[key] for key in sorted(new_hc)],
        "current_pip_findings": current_pip_findings,
        "current_setuptools_findings": current_setuptools_findings,
        "policy": policy,
        "finding_identity": "VulnerabilityID + package + package class + package type",
    }


def write_reports(output_dir: Path, comparison: dict[str, Any]) -> tuple[Path, Path]:
    output_dir.mkdir(parents=True, exist_ok=True)
    report = {
        "report_title": "Container Vulnerability Remediation Comparison",
        "schema_version": "1.0",
        "generated_at_utc": datetime.now(timezone.utc).isoformat(),
        "repository": "mailbkumar30/devsecops-security-pipeline",
        **comparison,
    }
    json_path = output_dir / "container-remediation-comparison.json"
    markdown_path = output_dir / "container-remediation-comparison.md"
    json_path.write_text(json.dumps(report, indent=2, sort_keys=True) + "\n", encoding="utf-8")

    before = report["baseline"]
    after = report["current"]
    delta = report["delta"]
    inventory = report["runtime_inventory"]
    lines = [
        "# Container Vulnerability Remediation Comparison",
        "",
        f"- Generated (UTC): {report['generated_at_utc']}",
        f"- Verification: **{report['status']}**",
        f"- Baseline commit: `{before['commit']}`",
        f"- Baseline image: `{before['image']}`",
        f"- Current image: `{after['image']}`",
        f"- Baseline scan time (UTC): {before['scanned_at_utc']}",
        "",
        "## Before / after",
        "",
        "| Metric | Baseline | Current |",
        "|---|---:|---:|",
        f"| Total findings | {before['finding_count']} | {after['finding_count']} |",
    ]
    for severity in SEVERITIES:
        lines.append(
            f"| {severity.title()} | {before['severity_counts'].get(severity, 0)} | "
            f"{after['severity_counts'].get(severity, 0)} |"
        )
    lines.extend([
        f"| Combined High/Critical | {before['critical_high_count']} | {after['critical_high_count']} |",
        f"| Baseline pip findings | {before['pip_finding_count']} | {after['pip_vulnerability_count']} |",
        "",
        "## Runtime package inventory",
        "",
        f"- CycloneDX components: **{inventory['component_count']}**",
        f"- pip components: **{len(inventory['pip_components'])}**",
        f"- setuptools components: **{len(inventory['setuptools_components'])}**",
        "",
        "## Remediation movement",
        "",
        f"- Net reduction in total findings: **{delta['net_finding_reduction']}**",
        f"- Baseline High/Critical identities no longer present: **{delta['resolved_high_critical_count']}**",
        f"- Baseline High/Critical identities still present: **{delta['persistent_high_critical_count']}**",
        f"- New High/Critical identities: **{delta['introduced_high_critical_count']}**",
        "",
        "## Policy checks",
        "",
    ])
    for name, passed in report["checks"].items():
        lines.append(f"- [{'x' if passed else ' '}] {name}")
    lines.extend([
        "",
        "## Newly introduced High/Critical findings",
        "",
        "| Severity | Advisory | Package | Installed version | Package class |",
        "|---|---|---|---|---|",
    ])
    introduced = report["introduced_high_critical"]
    if introduced:
        for item in introduced:
            lines.append(
                f"| {item['severity']} | {item['id']} | {item['package']} | "
                f"{item['installed_version']} | {item['package_class']} |"
            )
    else:
        lines.append("| — | None | — | — | — |")
    lines.extend([
        "",
        "## Interpretation",
        "",
        "- Total-finding change is a net comparison against the stored baseline count; the baseline intentionally preserves the full count and all High/Critical identities rather than every lower-severity identity.",
        "- High/Critical findings are compared by advisory ID, package, package class, and package type. Version and target are excluded so the same advisory remains identifiable after a package update.",
        "- Runtime package absence is verified from CycloneDX components, independently of whether a package currently has known vulnerability findings.",
        "- CI requires a lower total finding count, no new High/Critical identities, no increase in combined High/Critical findings, and no pip or setuptools components in the runtime SBOM.",
        "- This is a container-specific remediation check. It does not make the custom Semgrep release gate a unified decision across all security scanners.",
        "- Remaining findings require triage. A clean scan is not proof that the image is vulnerability-free.",
        "",
    ])
    markdown_path.write_text("\n".join(lines), encoding="utf-8")
    return json_path, markdown_path


def main() -> int:
    parser = argparse.ArgumentParser(description="Compare Trivy image findings against the approved pre-remediation baseline.")
    parser.add_argument("--baseline", type=Path, required=True)
    parser.add_argument("--current", type=Path, required=True)
    parser.add_argument("--sbom", type=Path, required=True)
    parser.add_argument("--policy", type=Path, required=True)
    parser.add_argument("--output-dir", type=Path, default=Path("reports/container"))
    args = parser.parse_args()
    try:
        baseline = json.loads(args.baseline.read_text(encoding="utf-8"))
        current = json.loads(args.current.read_text(encoding="utf-8"))
        sbom = json.loads(args.sbom.read_text(encoding="utf-8"))
        policy = json.loads(args.policy.read_text(encoding="utf-8"))
        if not isinstance(policy, dict):
            raise ValueError("Policy must be a JSON object.")
        comparison = compare_scans(baseline, current, sbom, policy)
        json_path, markdown_path = write_reports(args.output_dir, comparison)
    except (OSError, json.JSONDecodeError, ValueError, TypeError, KeyError) as error:
        print(f"Unable to compare container scans: {error}", file=sys.stderr)
        return 2

    for name, passed in comparison["checks"].items():
        print(f"{'PASS' if passed else 'FAIL'}: {name}")
    print(
        f"Container remediation comparison: {comparison['status']} | "
        f"net reduction {comparison['delta']['net_finding_reduction']} | "
        f"{comparison['delta']['resolved_high_critical_count']} High/Critical identities resolved | "
        f"{comparison['delta']['introduced_high_critical_count']} introduced"
    )
    print(f"JSON report: {json_path}")
    print(f"Markdown report: {markdown_path}")
    return 0 if comparison["status"] == "PASS" else 1


if __name__ == "__main__":
    raise SystemExit(main())

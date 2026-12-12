"""Verify the Semgrep training lab and emit an evidence-based report.

The intentionally vulnerable functions are scanned as source text only. They
are never imported or executed. Report severity is the Semgrep rule severity,
not a CVSS score or a contextual risk rating.
"""

from __future__ import annotations

import argparse
import json
import subprocess
import sys
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[1]
CONFIG = ROOT / ".semgrep" / "rules.yml"
VULNERABLE = ROOT / "security_lab" / "vulnerable_examples.py"
FIXED = ROOT / "security_lab" / "fixed_examples.py"

RULE_CATALOG: dict[str, dict[str, str]] = {
    "python-dangerous-eval": {
        "title": "Dynamic code evaluation",
        "cwe": "CWE-95",
        "root_cause": "The application evaluates a dynamically supplied expression as Python code.",
        "impact": "If an attacker can influence the evaluated expression, they may execute code with the application's privileges. The pattern alone does not prove that the value is attacker-controlled.",
        "remediation": "Avoid eval(). If the requirement is to parse Python literals, use ast.literal_eval(). Prefer a narrowly defined data format and validate its schema.",
    },
    "python-shell-true": {
        "title": "Subprocess invoked through a shell",
        "cwe": "CWE-78",
        "root_cause": "A subprocess invocation enables shell interpretation of a command string.",
        "impact": "If untrusted input reaches the command string, shell metacharacters may alter the command and lead to unintended command execution. Review the full data flow and command construction.",
        "remediation": "Pass an argument list to subprocess and keep shell=False. Validate each argument against an allowlist and avoid constructing commands from untrusted strings.",
    },
    "python-unsafe-pickle": {
        "title": "Deserialization with pickle",
        "cwe": "CWE-502",
        "root_cause": "The code deserializes a pickle payload.",
        "impact": "Loading an untrusted pickle can invoke attacker-controlled object construction and may result in code execution in the consuming process.",
        "remediation": "Do not load pickle data from untrusted or tamperable sources. Use a data-only format such as JSON and validate the resulting schema.",
    },
    "python-weak-md5": {
        "title": "Use of MD5",
        "cwe": "CWE-327",
        "root_cause": "The code uses MD5 as a digest algorithm.",
        "impact": "MD5 is unsuitable where collision resistance is required, such as security-sensitive integrity or signature workflows. The finding does not determine whether this particular digest is used for a security purpose.",
        "remediation": "Use SHA-256 or a modern, purpose-appropriate cryptographic construction where collision resistance is required. For password storage, use a dedicated password-hashing algorithm rather than a general-purpose hash.",
    },
}


def scan(path: Path) -> list[dict[str, Any]]:
    """Run the repository rules against one fixture and return normalized results."""
    command = [
        "semgrep",
        "scan",
        "--quiet",
        "--json",
        "--config",
        str(CONFIG),
        str(path),
    ]
    result = subprocess.run(
        command,
        cwd=ROOT,
        check=False,
        capture_output=True,
        text=True,
    )

    # Semgrep may use exit code 1 when findings are present. Other non-zero
    # statuses indicate that the scan itself failed.
    if result.returncode not in (0, 1):
        raise RuntimeError(
            f"Semgrep failed for {path.name} (exit {result.returncode}):\n"
            f"{result.stderr or result.stdout}"
        )

    try:
        report = json.loads(result.stdout)
    except json.JSONDecodeError as error:
        raise RuntimeError(
            f"Semgrep did not return valid JSON for {path.name}: {error}\n"
            f"{result.stderr}"
        ) from error

    errors = report.get("errors", [])
    if errors:
        messages = "\n".join(item.get("message", str(item)) for item in errors)
        raise RuntimeError(f"Semgrep reported scan errors for {path.name}:\n{messages}")

    normalized: list[dict[str, Any]] = []
    for finding in report.get("results", []):
        rule_id = finding["check_id"].split(".")[-1]
        location = finding.get("start", {})
        raw_path = Path(finding.get("path", str(path)))
        try:
            display_path = str(raw_path.resolve().relative_to(ROOT.resolve()))
        except (OSError, ValueError):
            display_path = raw_path.as_posix()

        extra = finding.get("extra", {})
        normalized.append(
            {
                "rule_id": rule_id,
                "path": display_path,
                "line": location.get("line"),
                "column": location.get("col"),
                "severity": str(extra.get("severity", "UNKNOWN")).upper(),
                "message": extra.get("message", ""),
            }
        )

    return normalized


def write_report(
    output_dir: Path,
    vulnerable_findings: list[dict[str, Any]],
    fixed_findings: list[dict[str, Any]],
) -> tuple[Path, Path]:
    output_dir.mkdir(parents=True, exist_ok=True)

    findings: list[dict[str, Any]] = []
    for item in vulnerable_findings:
        rule_id = item["rule_id"]
        if rule_id not in RULE_CATALOG:
            continue
        catalog = RULE_CATALOG[rule_id]
        findings.append(
            {
                **item,
                "title": catalog["title"],
                "cwe": catalog["cwe"],
                "root_cause": catalog["root_cause"],
                "potential_impact": catalog["impact"],
                "remediation": catalog["remediation"],
                "cvss": None,
                "cvss_note": "Not assigned: exploitability and deployment context have not been assessed.",
                "verification": {
                    "vulnerable_fixture_detected": True,
                    "safer_comparison_fixture_detected": False,
                    "status": "PASS",
                },
            }
        )

    fixed_rule_ids = sorted(
        {item["rule_id"] for item in fixed_findings if item["rule_id"] in RULE_CATALOG}
    )
    rule_ids_found = {item["rule_id"] for item in findings}
    by_severity: dict[str, int] = {}
    for item in findings:
        severity = item["severity"]
        by_severity[severity] = by_severity.get(severity, 0) + 1

    generated_at = datetime.now(timezone.utc).isoformat()
    report: dict[str, Any] = {
        "report_title": "Semgrep SAST Vulnerability Assessment",
        "schema_version": "1.0",
        "generated_at_utc": generated_at,
        "repository": "mailbkumar30/devsecops-security-pipeline",
        "assessment_scope": {
            "scanner": "Semgrep",
            "rule_config": ".semgrep/rules.yml",
            "vulnerable_fixture": "security_lab/vulnerable_examples.py",
            "safer_comparison_fixture": "security_lab/fixed_examples.py",
            "scope_note": "This report covers isolated static-analysis training fixtures only. It does not describe vulnerabilities in the production sample application.",
        },
        "summary": {
            "expected_custom_rules": len(RULE_CATALOG),
            "custom_rules_detected": len(rule_ids_found),
            "vulnerable_fixture_check": "PASS" if set(RULE_CATALOG).issubset(rule_ids_found) else "FAIL",
            "safer_fixture_custom_findings": len(fixed_rule_ids),
            "safer_fixture_check": "PASS" if not fixed_rule_ids else "FAIL",
            "semgrep_rule_severity_counts": by_severity,
            "cvss_assigned": False,
        },
        "findings": findings,
        "safer_fixture_findings": fixed_findings,
        "limitations": [
            "Semgrep rule severity is a scanner rule label, not a contextual risk rating or CVSS score.",
            "Pattern matches identify code constructs; they do not by themselves prove attacker control, reachability, exploitability, or business impact.",
            "The safer comparison file is a teaching counterpart, not a production remediation patch.",
            "The vulnerable fixture is scanned as text and must never be imported, executed, or deployed.",
        ],
    }

    json_path = output_dir / "vulnerability-report.json"
    markdown_path = output_dir / "vulnerability-report.md"
    json_path.write_text(json.dumps(report, indent=2, sort_keys=True) + "\n", encoding="utf-8")

    lines = [
        "# Semgrep SAST Vulnerability Assessment",
        "",
        f"- **Generated (UTC):** {generated_at}",
        "- **Repository:** `mailbkumar30/devsecops-security-pipeline`",
        "- **Scanner:** Semgrep with repository-specific rules",
        "- **Scope:** isolated static-analysis training fixtures only",
        "",
        "> This report does not describe vulnerabilities in the production sample application. The vulnerable fixture is scanned as source text only and must never be imported, executed, or deployed.",
        "",
        "## Executive summary",
        "",
        f"- Expected custom rules: **{len(RULE_CATALOG)}**",
        f"- Rules detected in vulnerable fixture: **{len(rule_ids_found)}/{len(RULE_CATALOG)}**",
        f"- Safer comparison fixture custom findings: **{len(fixed_rule_ids)}**",
        "- CVSS: **Not assigned**; application context and exploitability have not been assessed.",
        "",
        "### Findings",
        "",
        "| Rule | CWE | Semgrep rule severity | Location |",
        "|---|---|---:|---|",
    ]
    for item in findings:
        location = f"`{item['path']}:{item['line'] or '?'}`"
        lines.append(
            f"| `{item['rule_id']}` | {item['cwe']} | {item['severity']} | {location} |"
        )

    for index, item in enumerate(findings, start=1):
        lines.extend(
            [
                "",
                f"## {index}. {item['title']}",
                "",
                f"- **Rule ID:** `{item['rule_id']}`",
                f"- **CWE:** {item['cwe']}",
                f"- **Semgrep rule severity:** {item['severity']}",
                f"- **Location:** `{item['path']}:{item['line'] or '?'}`",
                "- **CVSS:** Not assigned; requires contextual assessment.",
                "",
                "### Scanner observation",
                "",
                item["message"] or "The configured Semgrep rule matched this source pattern.",
                "",
                "### Root cause",
                "",
                item["root_cause"],
                "",
                "### Potential security impact",
                "",
                item["potential_impact"],
                "",
                "### Remediation recommendation",
                "",
                item["remediation"],
                "",
                "### Verification",
                "",
                "- Vulnerable training fixture: **detected**.",
                "- Safer comparison fixture: **no matching custom rule detected**.",
                "- Verification status: **PASS**.",
            ]
        )

    lines.extend(
        [
            "",
            "## Methodology and limitations",
            "",
            "- Findings are based on configured Semgrep pattern rules and the exact fixture paths above.",
            "- Rule severity is reproduced from Semgrep metadata; it is not a CVSS score or a final risk classification.",
            "- Confirm data flow, trust boundaries, reachability, runtime configuration, and compensating controls before assigning business risk.",
            "- The safer comparison fixture demonstrates pattern-level validation; it is not proof of a production fix.",
            "- No real credentials, production data, or third-party systems are used in this lab.",
            "",
            "## Verification result",
            "",
            f"- Vulnerable fixture check: **{report['summary']['vulnerable_fixture_check']}**",
            f"- Safer comparison check: **{report['summary']['safer_fixture_check']}**",
            "",
        ]
    )
    markdown_path.write_text("\n".join(lines), encoding="utf-8")
    return json_path, markdown_path


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--output-dir",
        type=Path,
        default=ROOT / "reports",
        help="Directory for generated JSON and Markdown reports (default: reports/).",
    )
    args = parser.parse_args()

    vulnerable_findings = scan(VULNERABLE)
    found_rule_ids = {item["rule_id"] for item in vulnerable_findings}
    missing = set(RULE_CATALOG) - found_rule_ids
    if missing:
        print(
            "FAIL: Semgrep did not detect expected vulnerable patterns: "
            + ", ".join(sorted(missing)),
            file=sys.stderr,
        )
        return 1

    print("PASS: Semgrep detected all expected vulnerable patterns:")
    for rule_id in sorted(RULE_CATALOG):
        print(f"  - {rule_id}")

    fixed_findings = scan(FIXED)
    unexpected = {
        item["rule_id"] for item in fixed_findings if item["rule_id"] in RULE_CATALOG
    }
    if unexpected:
        print(
            "FAIL: safer examples triggered rules: "
            + ", ".join(sorted(unexpected)),
            file=sys.stderr,
        )
        return 1

    print("PASS: safer comparison examples produced no findings from the lab rules.")
    output_dir = (
        args.output_dir if args.output_dir.is_absolute() else ROOT / args.output_dir
    )
    json_path, markdown_path = write_report(
        output_dir, vulnerable_findings, fixed_findings
    )
    print(f"PASS: generated JSON report: {json_path.relative_to(ROOT)}")
    print(f"PASS: generated Markdown report: {markdown_path.relative_to(ROOT)}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

"""Verify API security findings before and after remediation.

The vulnerable source is scanned as text only. The scanner output is evaluated
with the same policy engine used by the release gate. A successful verification
requires BLOCK before remediation and PASS after remediation.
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
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from scripts.security_gate import evaluate_sarif, write_reports
CONFIG = ROOT / ".semgrep" / "rules.yml"
VULNERABLE = ROOT / "security_lab" / "api_vulnerable.py"
FIXED = ROOT / "security_lab" / "api_fixed.py"
POLICY = ROOT / "security" / "gate-policy.json"

EXPECTED_RULES = {
    "api-sql-injection",
    "api-hardcoded-api-key",
    "api-broken-object-authorization",
}


def scan_to_sarif(source: Path, output: Path) -> dict[str, Any]:
    """Run Semgrep against one fixture and return parsed SARIF."""
    output.parent.mkdir(parents=True, exist_ok=True)
    command = [
        "semgrep",
        "scan",
        "--config",
        str(CONFIG),
        "--sarif",
        "--output",
        str(output),
        str(source),
    ]
    result = subprocess.run(
        command,
        cwd=ROOT,
        check=False,
        capture_output=True,
        text=True,
    )
    if result.returncode not in (0, 1):
        raise RuntimeError(
            f"Semgrep failed for {source.name} (exit {result.returncode}):\n"
            f"{result.stderr or result.stdout}"
        )
    if not output.exists():
        raise RuntimeError(f"Semgrep did not create SARIF output: {output}")

    try:
        sarif = json.loads(output.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as error:
        raise RuntimeError(f"Unable to read SARIF output {output}: {error}") from error

    if sarif.get("version") != "2.1.0" or not isinstance(sarif.get("runs"), list):
        raise RuntimeError(f"Semgrep output is not valid SARIF 2.1.0: {output}")
    errors = [
        error
        for run in sarif.get("runs", [])
        for error in run.get("invocations", [])
        if error.get("executionSuccessful") is False
    ]
    if errors:
        raise RuntimeError(f"Semgrep reported an unsuccessful scan for {source.name}")
    return sarif


def result_rule_ids(sarif: dict[str, Any]) -> set[str]:
    return {
        str(result.get("ruleId")).rsplit(".", 1)[-1]
        for run in sarif.get("runs", [])
        for result in run.get("results", [])
        if result.get("ruleId")
    }


def assess_remediation(
    vulnerable_sarif: dict[str, Any],
    fixed_sarif: dict[str, Any],
    policy: dict[str, Any],
) -> dict[str, Any]:
    """Compare detection and gate decisions for vulnerable and fixed fixtures."""
    vulnerable_ids = result_rule_ids(vulnerable_sarif)
    fixed_ids = result_rule_ids(fixed_sarif)

    vulnerable_gate = evaluate_sarif(vulnerable_sarif, policy)
    fixed_gate = evaluate_sarif(fixed_sarif, policy)

    before_findings = [
        item for item in vulnerable_gate["findings"]
        if item["rule_id"].rsplit(".", 1)[-1] in EXPECTED_RULES
    ]
    missing_before = sorted(EXPECTED_RULES - vulnerable_ids)
    still_present_after = sorted(EXPECTED_RULES & fixed_ids)
    non_high_findings = sorted(
        item["rule_id"].rsplit(".", 1)[-1]
        for item in before_findings
        if item["severity"] != "HIGH"
    )

    checks = {
        "all_expected_vulnerabilities_detected_before_fix": not missing_before,
        "no_expected_vulnerabilities_detected_after_fix": not still_present_after,
        "vulnerable_version_is_blocked": vulnerable_gate["decision"] == "BLOCK",
        "fixed_version_passes_gate": fixed_gate["decision"] == "PASS",
        "all_api_findings_receive_high_policy_tier": not non_high_findings,
    }
    failed_checks = [name for name, passed in checks.items() if not passed]

    return {
        "status": "PASS" if not failed_checks else "FAIL",
        "checks": checks,
        "failed_checks": failed_checks,
        "expected_rule_ids": sorted(EXPECTED_RULES),
        "detected_before": sorted(EXPECTED_RULES & vulnerable_ids),
        "detected_after": sorted(EXPECTED_RULES & fixed_ids),
        "missing_before": missing_before,
        "still_present_after": still_present_after,
        "non_high_findings": non_high_findings,
        "before_gate": vulnerable_gate,
        "after_gate": fixed_gate,
        "findings_before": before_findings,
        "cvss_assigned": False,
        "risk_note": (
            "HIGH is the repository's configured policy tier for these API "
            "patterns. It is not a contextual CVSS score or a substitute for "
            "reachability and business-impact analysis."
        ),
    }


def write_assessment(output_dir: Path, assessment: dict[str, Any]) -> tuple[Path, Path]:
    output_dir.mkdir(parents=True, exist_ok=True)
    generated_at = datetime.now(timezone.utc).isoformat()
    report = {
        "report_title": "API Security Remediation Comparison",
        "schema_version": "1.0",
        "generated_at_utc": generated_at,
        "repository": "mailbkumar30/devsecops-security-pipeline",
        "scope": {
            "vulnerable_fixture": "security_lab/api_vulnerable.py",
            "fixed_fixture": "security_lab/api_fixed.py",
            "scanner": "Semgrep",
            "gate_policy": "security/gate-policy.json",
        },
        **assessment,
    }

    json_path = output_dir / "api-remediation-report.json"
    markdown_path = output_dir / "api-remediation-report.md"
    json_path.write_text(
        json.dumps(report, indent=2, sort_keys=True) + "\n",
        encoding="utf-8",
    )

    lines = [
        "# API Security Remediation Comparison",
        "",
        f"- **Generated (UTC):** {generated_at}",
        "- **Scope:** isolated API training fixtures; not the deployable app/ service",
        f"- **Verification:** **{report['status']}**",
        "",
        "## Before vs. after",
        "",
        "| Check | Vulnerable API | Remediated API |",
        "|---|---|---|",
        f"| Semgrep API findings | {len(report['detected_before'])}/3 expected | {len(report['detected_after'])} expected findings remain |",
        f"| Policy gate | **{report['before_gate']['decision']}** | **{report['after_gate']['decision']}** |",
        "",
        "## Findings detected before remediation",
        "",
        "| Rule | Policy tier | Gate action |",
        "|---|---|---|",
    ]
    for item in report["findings_before"]:
        action = "BLOCK" if item["blocking"] else (
            "WARN" if item["warning"] else "REPORT"
        )
        lines.append(f"| {item['rule_id']} | {item['severity']} | {action} |")

    lines.extend(
        [
            "",
            "## Remediation controls",
            "",
            "| Risk | Vulnerable pattern | Safer pattern |",
            "|---|---|---|",
            "| SQL injection (CWE-89) | SQL query built with an f-string | Parameterized query with bound values |",
            "| Hardcoded API key (CWE-798) | Credential embedded in source and compared directly | Runtime-provided secret and constant-time comparison |",
            "| Broken object authorization / IDOR (CWE-639) | Object loaded by identifier only | Query constrained by both object ID and authenticated owner ID |",
            "",
            "## Verification checks",
            "",
        ]
    )
    for name, passed in report["checks"].items():
        lines.append(f"- [{'x' if passed else ' '}] {name}")

    lines.extend(
        [
            "",
            "## Risk interpretation and limitations",
            "",
            report["risk_note"],
            "",
            "- The lab uses rule-specific policy overrides to classify all three patterns as HIGH, which blocks the vulnerable fixture.",
            "- The fixed fixture must produce no findings for these three custom rules and must evaluate to PASS.",
            "- A static pattern match does not by itself prove attacker reachability or exploitability.",
            "- The vulnerable fixture is scanned as source text only. Do not import, execute, expose, or deploy it.",
            "- The fixed file illustrates safer patterns; a production implementation still needs framework-level authorization, secret management, input validation, and integration testing.",
            "- CVSS is not assigned because exploitability, deployment context, and business impact have not been assessed.",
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
        default=ROOT / "reports" / "api-remediation",
    )
    args = parser.parse_args()
    output_dir = (
        args.output_dir if args.output_dir.is_absolute() else ROOT / args.output_dir
    )

    try:
        policy = json.loads(POLICY.read_text(encoding="utf-8"))
        vulnerable_sarif_path = output_dir / "api-vulnerable.sarif"
        fixed_sarif_path = output_dir / "api-fixed.sarif"
        vulnerable_sarif = scan_to_sarif(VULNERABLE, vulnerable_sarif_path)
        fixed_sarif = scan_to_sarif(FIXED, fixed_sarif_path)
        assessment = assess_remediation(vulnerable_sarif, fixed_sarif, policy)

        write_reports(
            dict(assessment["before_gate"]),
            output_dir / "vulnerable-gate",
            vulnerable_sarif_path,
        )
        write_reports(
            dict(assessment["after_gate"]),
            output_dir / "fixed-gate",
            fixed_sarif_path,
        )
        json_path, markdown_path = write_assessment(output_dir, assessment)
    except (OSError, json.JSONDecodeError, RuntimeError, KeyError, TypeError, ValueError) as error:
        print(f"API remediation verification error: {error}", file=sys.stderr)
        return 2

    for name, passed in assessment["checks"].items():
        print(f"{'PASS' if passed else 'FAIL'}: {name}")
    print(
        "API remediation comparison: "
        f"{assessment['before_gate']['decision']} before -> "
        f"{assessment['after_gate']['decision']} after"
    )
    print(f"JSON report: {json_path.relative_to(ROOT)}")
    print(f"Markdown report: {markdown_path.relative_to(ROOT)}")

    return 0 if assessment["status"] == "PASS" else 1


if __name__ == "__main__":
    raise SystemExit(main())

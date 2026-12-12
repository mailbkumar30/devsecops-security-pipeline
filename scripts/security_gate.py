"""Apply a configurable release gate to a SARIF security scan.

The gate consumes SARIF and a JSON policy. It fails closed for findings whose
severity cannot be classified. Scanner severity and CVSS are kept distinct:
numeric SARIF security-severity values use the policy's score bands, while
SARIF result levels use the explicit fallback mapping in the policy.
"""

from __future__ import annotations

import argparse
import json
import sys
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[1]


def score_to_severity(score: Any, bands: dict[str, float]) -> str | None:
    """Map a numeric SARIF security-severity score using configured bands."""
    try:
        value = float(score)
    except (TypeError, ValueError):
        return None

    if not 0.0 <= value <= 10.0:
        return None
    if value >= float(bands["critical_min"]):
        return "CRITICAL"
    if value >= float(bands["high_min"]):
        return "HIGH"
    if value >= float(bands["medium_min"]):
        return "MEDIUM"
    return "LOW"


def _rule_catalog(run: dict[str, Any]) -> dict[str, dict[str, Any]]:
    driver = run.get("tool", {}).get("driver", {})
    rules = driver.get("rules", [])
    return {
        str(rule.get("id")): rule
        for rule in rules
        if rule.get("id") is not None
    }


def _result_rule_id(result: dict[str, Any], rules: list[dict[str, Any]]) -> str:
    if result.get("ruleId"):
        return str(result["ruleId"])

    index = result.get("ruleIndex")
    if isinstance(index, int) and 0 <= index < len(rules):
        return str(rules[index].get("id", "UNKNOWN_RULE"))
    return "UNKNOWN_RULE"


def _location(result: dict[str, Any]) -> tuple[str, int | None]:
    locations = result.get("locations") or []
    if not locations:
        return "unknown", None

    physical = locations[0].get("physicalLocation", {})
    artifact = physical.get("artifactLocation", {})
    uri = str(artifact.get("uri", "unknown"))
    region = physical.get("region", {})
    line = region.get("startLine")
    return uri, line if isinstance(line, int) else None


def _classify(
    rule_id: str,
    result: dict[str, Any],
    rule: dict[str, Any],
    policy: dict[str, Any],
) -> tuple[str, str]:
    overrides = policy.get("rule_severity_overrides", {})
    normalized_rule_id = rule_id.rsplit(".", 1)[-1]
    override_id = rule_id if rule_id in overrides else normalized_rule_id
    if override_id in overrides:
        return str(overrides[override_id]).upper(), "policy rule override"

    result_properties = result.get("properties", {}) or {}
    rule_properties = rule.get("properties", {}) or {}
    score = result_properties.get(
        "security-severity",
        rule_properties.get("security-severity"),
    )
    if score is not None:
        classified = score_to_severity(score, policy.get("score_bands", {}))
        if classified:
            return classified, f"SARIF security-severity score ({score})"

    result_level = str(result.get("level", "")).lower()
    rule_level = str(
        rule.get("defaultConfiguration", {}).get("level", "")
    ).lower()
    level = result_level or rule_level
    mapping = policy.get("sarif_level_mapping", {})
    if level in mapping:
        return str(mapping[level]).upper(), f"SARIF level ({level})"

    return "UNCLASSIFIED", "no policy mapping or recognized SARIF severity"


def evaluate_sarif(
    sarif: dict[str, Any],
    policy: dict[str, Any],
) -> dict[str, Any]:
    """Normalize SARIF results and decide PASS, WARN, or BLOCK."""
    blocking = {str(x).upper() for x in policy.get("blocking_severities", [])}
    warning = {str(x).upper() for x in policy.get("warning_severities", [])}
    informational = {
        str(x).upper() for x in policy.get("informational_severities", [])
    }
    unclassified_action = str(
        policy.get("unclassified_action", "BLOCK")
    ).upper()

    findings: list[dict[str, Any]] = []
    for run in sarif.get("runs", []):
        rules = run.get("tool", {}).get("driver", {}).get("rules", [])
        catalog = _rule_catalog(run)

        for result in run.get("results", []):
            rule_id = _result_rule_id(result, rules)
            rule = catalog.get(rule_id, {})
            severity, source = _classify(rule_id, result, rule, policy)
            path, line = _location(result)
            message = result.get("message", {}).get("text", "")

            findings.append(
                {
                    "rule_id": rule_id,
                    "severity": severity,
                    "classification_source": source,
                    "path": path,
                    "line": line,
                    "message": str(message),
                    "blocking": severity in blocking
                    or (severity == "UNCLASSIFIED" and unclassified_action == "BLOCK"),
                    "warning": severity in warning,
                    "informational": severity in informational,
                }
            )

    blockers = [
        item
        for item in findings
        if item["blocking"]
    ]
    warnings = [
        item
        for item in findings
        if item["warning"]
    ]
    informational_findings = [
        item
        for item in findings
        if item["informational"]
    ]
    unclassified = [
        item for item in findings if item["severity"] == "UNCLASSIFIED"
    ]

    if blockers:
        decision = "BLOCK"
    elif warnings:
        decision = "WARN"
    else:
        decision = "PASS"

    counts: dict[str, int] = {}
    for item in findings:
        counts[item["severity"]] = counts.get(item["severity"], 0) + 1

    return {
        "decision": decision,
        "policy_name": policy.get("policy_name", "Unnamed policy"),
        "policy_version": policy.get("policy_version", "unknown"),
        "total_findings": len(findings),
        "severity_counts": counts,
        "blocking_count": len(blockers),
        "warning_count": len(warnings),
        "informational_count": len(informational_findings),
        "unclassified_count": len(unclassified),
        "findings": findings,
        "policy": {
            "blocking_severities": sorted(blocking),
            "warning_severities": sorted(warning),
            "informational_severities": sorted(informational),
            "unclassified_action": unclassified_action,
            "fail_on_warning": bool(policy.get("fail_on_warning", False)),
        },
    }


def write_reports(
    report: dict[str, Any],
    output_dir: Path,
    sarif_path: Path,
) -> tuple[Path, Path]:
    output_dir.mkdir(parents=True, exist_ok=True)
    generated_at = datetime.now(timezone.utc).isoformat()
    report["generated_at_utc"] = generated_at
    report["sarif_source"] = str(sarif_path)

    json_path = output_dir / "gate-report.json"
    markdown_path = output_dir / "gate-report.md"
    json_path.write_text(
        json.dumps(report, indent=2, sort_keys=True) + "\n",
        encoding="utf-8",
    )

    lines = [
        "# DevSecOps Release Gate Report",
        "",
        f"- **Generated (UTC):** {generated_at}",
        f"- **Policy:** {report['policy_name']} (version {report['policy_version']})",
        f"- **SARIF input:** {sarif_path}",
        f"- **Decision:** **{report['decision']}**",
        "",
        "## Summary",
        "",
        f"- Total findings: **{report['total_findings']}**",
        f"- Blocking findings: **{report['blocking_count']}**",
        f"- Medium warnings: **{report['warning_count']}**",
        f"- Low informational findings: **{report['informational_count']}**",
        f"- Unclassified findings: **{report['unclassified_count']}**",
        "",
        "## Findings",
        "",
    ]

    if report["findings"]:
        lines.extend(
            [
                "| Severity | Rule | Location | Gate action |",
                "|---|---|---|---|",
            ]
        )
        for item in report["findings"]:
            location = f"{item['path']}:{item['line'] or '?'}"
            action = "BLOCK" if item["blocking"] else (
                "WARN" if item["warning"] else "REPORT"
            )
            lines.append(
                f"| {item['severity']} | {item['rule_id']} | "
                f"{location} | {action} |"
            )
            if item["message"]:
                lines.append("")
                lines.append(f"**{item['rule_id']} — scanner message:** {item['message']}")
    else:
        lines.append("No findings were returned by the release-scope SARIF scan.")

    lines.extend(
        [
            "",
            "## Policy interpretation",
            "",
            "- Critical and High findings block the release gate.",
            "- Medium findings produce a warning; they do not block by default.",
            "- Low findings are informational.",
            "- Unclassified findings block by default (fail closed).",
            "- A rule-specific override takes precedence over SARIF score or level.",
            "- Numeric SARIF security-severity values are mapped using the policy score bands.",
            "- SARIF error/warning/note levels are fallbacks, not CVSS scores.",
            "",
            "## Scope and limitations",
            "",
            "The release scan targets the deployable application source. Intentionally vulnerable training fixtures are validated in a separate lab scan and are excluded from this release decision. Scanner results still require triage for reachability, attacker control, exploitability, and business context.",
            "",
        ]
    )
    markdown_path.write_text("\n".join(lines), encoding="utf-8")
    return json_path, markdown_path


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--sarif", required=True, type=Path)
    parser.add_argument(
        "--policy",
        type=Path,
        default=ROOT / "security" / "gate-policy.json",
    )
    parser.add_argument(
        "--output-dir",
        type=Path,
        default=ROOT / "reports" / "gate",
    )
    args = parser.parse_args()

    try:
        sarif = json.loads(args.sarif.read_text(encoding="utf-8"))
        policy = json.loads(args.policy.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as error:
        print(f"ERROR: unable to load SARIF or gate policy: {error}", file=sys.stderr)
        return 2

    if sarif.get("version") != "2.1.0" or not isinstance(sarif.get("runs"), list):
        print("ERROR: input is not a valid SARIF 2.1.0 document.", file=sys.stderr)
        return 2

    try:
        report = evaluate_sarif(sarif, policy)
    except (KeyError, TypeError, ValueError) as error:
        print(f"ERROR: unable to evaluate policy: {error}", file=sys.stderr)
        return 2

    output_dir = (
        args.output_dir if args.output_dir.is_absolute() else ROOT / args.output_dir
    )
    sarif_path = args.sarif
    json_path, markdown_path = write_reports(report, output_dir, sarif_path)

    for item in report["findings"]:
        location = f"{item['path']}:{item['line'] or 1}"
        if item["blocking"]:
            print(f"::error file={location}::{item['severity']} {item['rule_id']}: {item['message']}")
        elif item["warning"]:
            print(f"::warning file={location}::{item['severity']} {item['rule_id']}: {item['message']}")
        else:
            print(f"INFO: {item['severity']} {item['rule_id']} at {location}")

    print(
        f"Release gate: {report['decision']} | "
        f"findings={report['total_findings']} | "
        f"blocking={report['blocking_count']} | "
        f"warnings={report['warning_count']} | "
        f"informational={report['informational_count']} | "
        f"unclassified={report['unclassified_count']}"
    )
    print(f"JSON report: {json_path.relative_to(ROOT)}")
    print(f"Markdown report: {markdown_path.relative_to(ROOT)}")

    if report["decision"] == "BLOCK":
        return 1
    if report["decision"] == "WARN" and policy.get("fail_on_warning", False):
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

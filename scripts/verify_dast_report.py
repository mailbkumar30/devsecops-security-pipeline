"""Validate OWASP ZAP JSON output for the isolated local API DAST run."""

from __future__ import annotations

import argparse
import json
import sys
from collections import Counter
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[1]
EXPECTED_HOST = "127.0.0.1"
EXPECTED_PORT = "8081"
EXPECTED_PASSIVE_ALERT = "10021"


def collect_alerts(report: dict[str, Any]) -> list[dict[str, Any]]:
    alerts: list[dict[str, Any]] = []
    for site in report.get("site", []) or []:
        for alert in site.get("alerts", []) or []:
            if isinstance(alert, dict):
                alerts.append(alert)
    return alerts


def normalize_alert(alert: dict[str, Any]) -> dict[str, Any]:
    plugin_id = str(alert.get("pluginId", alert.get("alertRef", "")))
    risk = str(alert.get("riskdesc", alert.get("risk", "Informational")))
    instances = alert.get("instances", []) or []
    return {
        "plugin_id": plugin_id,
        "name": str(alert.get("name", alert.get("alert", "Unknown alert"))),
        "risk": risk,
        "confidence": str(alert.get("confidence", "")),
        "instance_count": len(instances),
        "cwe_id": str(alert.get("cweid", "")),
        "description": str(alert.get("desc", "")),
        "solution": str(alert.get("solution", "")),
    }


def verify_report(report: dict[str, Any]) -> dict[str, Any]:
    sites = report.get("site", []) or []
    scoped_sites = [
        site for site in sites
        if str(site.get("@host", site.get("host", ""))) == EXPECTED_HOST
        and str(site.get("@port", site.get("port", ""))) == EXPECTED_PORT
    ]
    raw_alerts = [
        alert for site in scoped_sites
        for alert in (site.get("alerts", []) or [])
        if isinstance(alert, dict)
    ]
    alerts = [normalize_alert(alert) for alert in raw_alerts]
    passive_header_found = any(
        alert["plugin_id"] == EXPECTED_PASSIVE_ALERT for alert in alerts
    )
    sql_injection_found = any(
        alert["plugin_id"] == "40018" for alert in alerts
    )

    risk_counts: Counter[str] = Counter()
    for alert in alerts:
        prefix = alert["risk"].split(" ", 1)[0].lower()
        risk_counts[prefix] += 1

    checks = {
        "report_contains_only_expected_local_target": bool(scoped_sites) and len(scoped_sites) == len(sites),
        "zap_returned_at_least_one_alert": bool(alerts),
        "zap_detected_sql_injection": sql_injection_found,
        "missing_x_content_type_options_alert_detected": passive_header_found,
    }
    return {
        "status": "PASS" if all(checks.values()) else "FAIL",
        "checks": checks,
        "target": f"http://{EXPECTED_HOST}:{EXPECTED_PORT}",
        "site_count": len(sites),
        "alert_count": len(alerts),
        "risk_counts": dict(sorted(risk_counts.items())),
        "sql_injection_alert_detected_by_zap": sql_injection_found,
        "alerts": alerts,
        "interpretation": (
            "The report is from an intentionally vulnerable local training API. "
            "A successful DAST run proves the scanner executed and detected the "
            "required missing-header condition; SQL injection is also recorded "
            "when ZAP's active rule 40018 confirms it. The separate runtime probe "
            "tests the SQL injection and unauthenticated invoice behavior directly."
        ),
    }


def write_reports(output_dir: Path, result: dict[str, Any]) -> tuple[Path, Path]:
    output_dir.mkdir(parents=True, exist_ok=True)
    generated = datetime.now(timezone.utc).isoformat()
    result["generated_at_utc"] = generated
    json_path = output_dir / "dast-assessment.json"
    markdown_path = output_dir / "dast-assessment.md"
    json_path.write_text(json.dumps(result, indent=2, sort_keys=True) + "\n", encoding="utf-8")

    lines = [
        "# OWASP ZAP DAST Assessment",
        "",
        f"- **Generated (UTC):** {generated}",
        f"- **Target:** {result['target']}",
        f"- **Verification:** **{result['status']}**",
        f"- **Total ZAP alerts:** **{result['alert_count']}**",
        "",
        "## Verification checks",
        "",
    ]
    for name, passed in result["checks"].items():
        lines.append(f"- [{'x' if passed else ' '}] {name}")
    lines.extend(
        [
            "",
            "## Risk summary",
            "",
            "| Risk | Alert count |",
            "|---|---:|",
        ]
    )
    for risk, count in result["risk_counts"].items():
        lines.append(f"| {risk.title()} | {count} |")
    lines.extend(
        [
            "",
            "## Alert details",
            "",
            "| Plugin ID | Alert | Risk | Instances |",
            "|---|---|---|---:|",
        ]
    )
    for alert in result["alerts"]:
        lines.append(
            f"| {alert['plugin_id']} | {alert['name']} | {alert['risk']} | {alert['instance_count']} |"
        )
    lines.extend(
        [
            "",
            "## Runtime security observations",
            "",
            f"- SQL injection alert from ZAP active rule 40018: **{'detected' if result['sql_injection_alert_detected_by_zap'] else 'not detected'}**.",
            "- The companion localhost-only probe independently checks SQL injection behavior, unauthenticated invoice access, and missing security headers.",
            "",
            "## Scope and limitations",
            "",
            "- Target is an intentionally vulnerable API bound to 127.0.0.1:8081 and populated only with synthetic in-memory data.",
            "- ZAP's OpenAPI API scan performs an API-tuned active scan; scan output is evidence, not proof that every vulnerability has been found.",
            "- BOLA/business authorization flaws may require authenticated multi-user test contexts and are not reliably established by generic scanner rules.",
            "- Never expose this training API or run the active scan against systems without explicit authorization.",
            "",
        ]
    )
    markdown_path.write_text("\n".join(lines), encoding="utf-8")
    return json_path, markdown_path


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--report", type=Path, required=True)
    parser.add_argument("--output-dir", type=Path, default=ROOT / "reports" / "dast")
    args = parser.parse_args()
    output_dir = args.output_dir if args.output_dir.is_absolute() else ROOT / args.output_dir
    try:
        report = json.loads(args.report.read_text(encoding="utf-8"))
        if not isinstance(report, dict):
            raise ValueError("ZAP report root must be a JSON object.")
        result = verify_report(report)
        json_path, markdown_path = write_reports(output_dir, result)
    except (OSError, json.JSONDecodeError, ValueError, TypeError) as error:
        print(f"Unable to validate ZAP report: {error}", file=sys.stderr)
        return 2

    for name, passed in result["checks"].items():
        print(f"{'PASS' if passed else 'FAIL'}: {name}")
    print(f"DAST report validation: {result['status']} | alerts={result['alert_count']}")
    print(f"Assessment JSON: {json_path.relative_to(ROOT)}")
    print(f"Assessment Markdown: {markdown_path.relative_to(ROOT)}")
    return 0 if result["status"] == "PASS" else 1


if __name__ == "__main__":
    raise SystemExit(main())

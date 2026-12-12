from __future__ import annotations

import argparse
import json
import subprocess
import sys
from pathlib import Path
from typing import Any

EXPECTED_PACKAGE = "urllib3"
EXPECTED_VERSION = "1.26.4"
EXPECTED_CVE = "CVE-2021-33503"


def dependency_entries(report: Any) -> list[dict[str, Any]]:
    if isinstance(report, list):
        return [item for item in report if isinstance(item, dict)]
    if isinstance(report, dict):
        values = report.get("dependencies", [])
        if isinstance(values, list):
            return [item for item in values if isinstance(item, dict)]
    return []


def find_expected_vulnerability(report: Any) -> list[dict[str, str]]:
    matches = []
    seen: set[tuple[str, str, str]] = set()
    for dependency in dependency_entries(report):
        if str(dependency.get("name", "")).lower() != EXPECTED_PACKAGE:
            continue
        if str(dependency.get("version", "")) != EXPECTED_VERSION:
            continue
        for vulnerability in dependency.get("vulns", []) or []:
            if not isinstance(vulnerability, dict):
                continue
            identifiers = {str(vulnerability.get("id", ""))}
            identifiers.update(str(item) for item in vulnerability.get("aliases", []) or [])
            if EXPECTED_CVE in identifiers:
                match_key = (EXPECTED_PACKAGE, EXPECTED_VERSION, EXPECTED_CVE)
                if match_key in seen:
                    continue
                seen.add(match_key)
                matches.append({
                    "package": EXPECTED_PACKAGE,
                    "version": EXPECTED_VERSION,
                    "vulnerability_id": str(vulnerability.get("id", "")),
                    "expected_cve": EXPECTED_CVE,
                    "fixed_versions": ", ".join(
                        str(item) for item in vulnerability.get("fix_versions", []) or []
                    ),
                })
    return matches


def verify_report(report: Any) -> dict[str, Any]:
    matches = find_expected_vulnerability(report)
    return {
        "status": "PASS" if matches else "FAIL",
        "expected_package": EXPECTED_PACKAGE,
        "expected_version": EXPECTED_VERSION,
        "expected_cve": EXPECTED_CVE,
        "detected": bool(matches),
        "matches": matches,
        "safety_note": "The vulnerable package is audited from a requirements fixture only; it is never installed into the application environment.",
    }


def main() -> int:
    parser = argparse.ArgumentParser(description="Verify known-vulnerable dependency detection.")
    parser.add_argument("--pip-audit", required=True)
    parser.add_argument("--requirements", type=Path, required=True)
    parser.add_argument("--report", type=Path, required=True)
    parser.add_argument("--verification", type=Path, required=True)
    args = parser.parse_args()
    args.report.parent.mkdir(parents=True, exist_ok=True)
    args.verification.parent.mkdir(parents=True, exist_ok=True)

    result = subprocess.run(
        [
            args.pip_audit, "--requirement", str(args.requirements),
            "--vulnerability-service", "osv", "--format", "json",
            "--output", str(args.report), "--progress-spinner", "off",
        ],
        check=False, capture_output=True, text=True,
    )
    if result.returncode not in (0, 1):
        print(result.stderr or result.stdout, file=sys.stderr)
        return 2

    try:
        raw = json.loads(args.report.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as error:
        print(f"Unable to parse pip-audit output: {error}", file=sys.stderr)
        return 2

    verification = verify_report(raw)
    args.verification.write_text(
        json.dumps(verification, indent=2, sort_keys=True) + "\n",
        encoding="utf-8",
    )
    if verification["detected"]:
        print(f"PASS: {EXPECTED_CVE} detected in {EXPECTED_PACKAGE}=={EXPECTED_VERSION}")
        for match in verification["matches"]:
            if match["fixed_versions"]:
                print(f"Fixed version(s): {match['fixed_versions']}")
        return 0
    print(f"FAIL: {EXPECTED_CVE} was not detected", file=sys.stderr)
    return 1


if __name__ == "__main__":
    raise SystemExit(main())

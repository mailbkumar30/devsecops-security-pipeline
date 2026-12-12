"""Verify that repository-specific Semgrep rules catch unsafe fixtures.

The intentionally vulnerable functions are scanned, never imported or executed.
"""

from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
CONFIG = ROOT / ".semgrep" / "rules.yml"
VULNERABLE = ROOT / "security_lab" / "vulnerable_examples.py"
FIXED = ROOT / "security_lab" / "fixed_examples.py"

EXPECTED_RULES = {
    "python-dangerous-eval",
    "python-shell-true",
    "python-unsafe-pickle",
    "python-weak-md5",
}


def scan(path: Path) -> set[str]:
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

    return {
        finding["check_id"].split(".")[-1]
        for finding in report.get("results", [])
    }


def main() -> int:
    vulnerable_findings = scan(VULNERABLE)
    missing = EXPECTED_RULES - vulnerable_findings
    if missing:
        print(
            "FAIL: Semgrep did not detect expected vulnerable patterns: "
            + ", ".join(sorted(missing)),
            file=sys.stderr,
        )
        return 1

    print("PASS: Semgrep detected all expected vulnerable patterns:")
    for rule_id in sorted(EXPECTED_RULES):
        print(f"  - {rule_id}")

    fixed_findings = scan(FIXED)
    unexpected = fixed_findings & EXPECTED_RULES
    if unexpected:
        print(
            "FAIL: safer examples triggered rules: "
            + ", ".join(sorted(unexpected)),
            file=sys.stderr,
        )
        return 1

    print("PASS: safer comparison examples produced no findings from the lab rules.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

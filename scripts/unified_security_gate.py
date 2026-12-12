from __future__ import annotations

import argparse
import json
import sys
from collections import Counter
from datetime import date, datetime, timezone
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from scripts.security_gate import evaluate_sarif


SCANNERS = {
    "semgrep",
    "gitleaks",
    "python-sca",
    "trivy-filesystem",
    "trivy-container",
}
TRIVY_SEVERITIES = {"CRITICAL", "HIGH", "MEDIUM", "LOW", "UNKNOWN"}


def _text(value: Any, default: str = "unknown") -> str:
    if value is None:
        return default
    value = str(value).strip()
    return value or default


def _load_json(path: Path) -> Any:
    return json.loads(path.read_text(encoding="utf-8"))


def _find_one(root: Path, filename: str) -> Path:
    matches = sorted(path for path in root.rglob(filename) if path.is_file())
    if len(matches) != 1:
        raise FileNotFoundError(
            f"Expected exactly one {filename} under {root}; found {len(matches)}."
        )
    return matches[0]


def _find_gitleaks_sarif(root: Path) -> Path:
    matches = sorted(
        path for path in root.rglob("*.sarif")
        if path.is_file()
    )
    if len(matches) != 1:
        raise FileNotFoundError(
            f"Expected exactly one Gitleaks SARIF file under {root}; found {len(matches)}."
        )
    return matches[0]


def _load_exceptions(data: Any, maximum_duration_days: int = 90) -> list[dict[str, Any]]:
    if not isinstance(data, dict) or data.get("schema_version") != "1.0":
        raise ValueError("Exception registry must be a schema_version 1.0 JSON object.")
    exceptions = data.get("exceptions")
    if not isinstance(exceptions, list):
        raise ValueError("Exception registry must contain an exceptions array.")

    required = {
        "exception_id", "scanner", "finding_id", "justification",
        "compensating_control", "owner", "approver", "created_at",
        "expires_at", "status",
    }
    seen_ids: set[str] = set()
    validated: list[dict[str, Any]] = []
    for index, item in enumerate(exceptions):
        if not isinstance(item, dict):
            raise ValueError(f"Exception at index {index} must be an object.")
        missing = sorted(required - set(item))
        if missing:
            raise ValueError(
                f"Exception at index {index} is missing: {', '.join(missing)}."
            )
        exception_id = _text(item.get("exception_id"), "")
        if not exception_id or exception_id in seen_ids:
            raise ValueError("Exception IDs must be non-empty and unique.")
        seen_ids.add(exception_id)

        scanner = _text(item.get("scanner"), "")
        if scanner not in SCANNERS:
            raise ValueError(f"Exception {exception_id} has an unknown scanner.")
        if scanner == "gitleaks":
            raise ValueError("Gitleaks secret findings cannot be exceptioned.")
        if not _text(item.get("finding_id"), ""):
            raise ValueError(f"Exception {exception_id} must identify one finding.")
        if not _text(item.get("justification"), ""):
            raise ValueError(f"Exception {exception_id} needs a business justification.")
        if not _text(item.get("compensating_control"), ""):
            raise ValueError(f"Exception {exception_id} needs a compensating control.")
        if not _text(item.get("owner"), "") or not _text(item.get("approver"), ""):
            raise ValueError(f"Exception {exception_id} needs an owner and approver.")
        if not (_text(item.get("package"), "") or _text(item.get("path"), "")):
            raise ValueError(
                f"Exception {exception_id} must narrow scope by package or path."
            )

        try:
            created = date.fromisoformat(_text(item.get("created_at"), ""))
            expires = date.fromisoformat(_text(item.get("expires_at"), ""))
        except ValueError as error:
            raise ValueError(
                f"Exception {exception_id} dates must use YYYY-MM-DD."
            ) from error
        if expires < created:
            raise ValueError(f"Exception {exception_id} expires before it was created.")
        if (expires - created).days > maximum_duration_days:
            raise ValueError(
                f"Exception {exception_id} exceeds the {maximum_duration_days}-day maximum duration."
            )

        status = _text(item.get("status"), "").lower()
        if status not in {"approved", "rejected"}:
            raise ValueError(
                f"Exception {exception_id} status must be approved or rejected."
            )
        validated.append({**item, "scanner": scanner, "created": created, "expires": expires})
    return validated


def _exception_matches(
    exception: dict[str, Any],
    finding: dict[str, Any],
) -> bool:
    if exception["status"].lower() != "approved":
        return False
    if exception["scanner"] != finding["scanner"]:
        return False
    if _text(exception.get("finding_id"), "") != finding["finding_id"]:
        return False

    exception_package = _text(exception.get("package"), "")
    exception_path = _text(exception.get("path"), "")
    if exception_package and exception_package != _text(finding.get("package"), ""):
        return False
    if exception_path and exception_path != _text(finding.get("path"), ""):
        return False
    return True


def _action_for_severity(severity: str, policy: dict[str, Any]) -> str:
    actions = policy.get("severity_actions", {})
    action = str(actions.get(severity, "BLOCK")).upper()
    return action if action in {"BLOCK", "WARN", "INFO"} else "BLOCK"


def _make_finding(
    scanner: str,
    kind: str,
    finding_id: str,
    severity: str,
    policy: dict[str, Any],
    *,
    package: str = "",
    installed_version: str = "",
    fixed_version: str = "",
    path: str = "",
    target: str = "",
    detail: str = "",
    exception_allowed: bool = True,
) -> dict[str, Any]:
    severity = _text(severity, "UNCLASSIFIED").upper()
    if severity not in {"CRITICAL", "HIGH", "MEDIUM", "LOW", "UNKNOWN", "UNCLASSIFIED"}:
        severity = "UNCLASSIFIED"
    if kind == "secret":
        action = "BLOCK"
        exception_allowed = False
    else:
        action = _action_for_severity(severity, policy)
    return {
        "scanner": scanner,
        "kind": kind,
        "finding_id": _text(finding_id, "UNCLASSIFIED"),
        "severity": severity,
        "package": package,
        "installed_version": installed_version,
        "fixed_version": fixed_version,
        "path": path,
        "target": target,
        "detail": detail,
        "gate_action": action,
        "exception_allowed": exception_allowed,
        "exception_id": None,
    }


def _sarif_location(result: dict[str, Any]) -> tuple[str, str]:
    locations = result.get("locations") or []
    if not locations:
        return "", ""
    physical = locations[0].get("physicalLocation", {}) or {}
    artifact = physical.get("artifactLocation", {}) or {}
    region = physical.get("region", {}) or {}
    return _text(artifact.get("uri"), ""), str(region.get("startLine", ""))


def _sarif_rule_id(result: dict[str, Any], rules: list[dict[str, Any]]) -> str:
    if result.get("ruleId"):
        return str(result["ruleId"])
    index = result.get("ruleIndex")
    if isinstance(index, int) and 0 <= index < len(rules):
        return _text(rules[index].get("id"), "UNCLASSIFIED")
    return "UNCLASSIFIED"


def _validate_sarif(data: Any, label: str) -> dict[str, Any]:
    if (
        not isinstance(data, dict)
        or data.get("version") != "2.1.0"
        or not isinstance(data.get("runs"), list)
    ):
        raise ValueError(f"{label} must be a SARIF 2.1.0 document.")
    return data


def _parse_semgrep(
    sarif: dict[str, Any],
    severity_policy: dict[str, Any],
    unified_policy: dict[str, Any],
) -> list[dict[str, Any]]:
    classification = evaluate_sarif(sarif, severity_policy)
    findings = []
    for item in classification["findings"]:
        findings.append(
            _make_finding(
                "semgrep",
                "code",
                _text(item.get("rule_id"), "UNCLASSIFIED"),
                _text(item.get("severity"), "UNCLASSIFIED"),
                unified_policy,
                path=_text(item.get("path"), ""),
                target=_text(item.get("path"), ""),
                detail="Semgrep production-scope SARIF finding",
            )
        )
    return findings


def _parse_gitleaks(sarif: dict[str, Any]) -> list[dict[str, Any]]:
    findings: list[dict[str, Any]] = []
    for run in sarif["runs"]:
        rules = run.get("tool", {}).get("driver", {}).get("rules", [])
        for result in run.get("results", []):
            if not isinstance(result, dict):
                continue
            rule_id = _sarif_rule_id(result, rules)
            path, line = _sarif_location(result)
            location = f"{path}:{line}" if line else path
            findings.append(
                _make_finding(
                    "gitleaks",
                    "secret",
                    rule_id,
                    "HIGH",
                    {"severity_actions": {"HIGH": "BLOCK"}},
                    path=path,
                    target=location,
                    detail="Secret detection result; secret values are deliberately omitted.",
                    exception_allowed=False,
                )
            )
    return findings


def _canonical_advisory(vulnerability: dict[str, Any]) -> str:
    aliases = vulnerability.get("aliases") or []
    aliases = [str(alias) for alias in aliases if str(alias).strip()]
    cves = sorted(alias for alias in aliases if alias.upper().startswith("CVE-"))
    if cves:
        return cves[0]
    if aliases:
        return sorted(aliases)[0]
    return _text(vulnerability.get("id"), "UNCLASSIFIED")


def _parse_pip_audit(
    audit: Any,
    policy: dict[str, Any],
) -> list[dict[str, Any]]:
    if not isinstance(audit, dict) or not isinstance(audit.get("dependencies"), list):
        raise ValueError("pip-audit JSON must contain a dependencies array.")

    findings: list[dict[str, Any]] = []
    for dependency in audit["dependencies"]:
        if not isinstance(dependency, dict):
            continue
        package = _text(dependency.get("name"), "unknown")
        version = _text(dependency.get("version"), "unknown")
        vulnerabilities = dependency.get("vulns") or []
        if not isinstance(vulnerabilities, list):
            raise ValueError(f"pip-audit vulnerability list is invalid for {package}.")
        for vulnerability in vulnerabilities:
            if not isinstance(vulnerability, dict):
                continue
            findings.append(
                _make_finding(
                    "python-sca",
                    "dependency",
                    _canonical_advisory(vulnerability),
                    "UNCLASSIFIED",
                    policy,
                    package=package,
                    installed_version=version,
                    fixed_version=", ".join(
                        str(item) for item in vulnerability.get("fix_versions", []) or []
                    ) or "Not provided",
                    detail="Known vulnerable Python dependency; pip-audit does not provide a severity in this report.",
                )
            )
    return findings


def _path_is_excluded(target: str, excluded_prefixes: list[str]) -> bool:
    normalized = target.replace("\\", "/").lstrip("./")
    return any(
        normalized == prefix.rstrip("/")
        or normalized.startswith(prefix.rstrip("/") + "/")
        for prefix in excluded_prefixes
    )


def _parse_trivy(
    report: Any,
    scanner: str,
    policy: dict[str, Any],
) -> list[dict[str, Any]]:
    if not isinstance(report, dict) or not isinstance(report.get("Results"), list):
        raise ValueError(f"{scanner} Trivy JSON must contain a Results array.")

    findings: list[dict[str, Any]] = []
    excluded = policy.get("excluded_filesystem_paths", []) if scanner == "trivy-filesystem" else []

    for result in report["Results"]:
        if not isinstance(result, dict):
            continue
        target = _text(result.get("Target"), "")
        package_class = _text(result.get("Class"), "")
        package_type = _text(result.get("Type"), "")

        if _path_is_excluded(target, excluded):
            continue

        for vulnerability in result.get("Vulnerabilities") or []:
            if not isinstance(vulnerability, dict):
                continue
            findings.append(
                _make_finding(
                    scanner,
                    "vulnerability",
                    _text(vulnerability.get("VulnerabilityID"), "UNCLASSIFIED"),
                    _text(vulnerability.get("Severity"), "UNCLASSIFIED"),
                    policy,
                    package=_text(vulnerability.get("PkgName"), "unknown"),
                    installed_version=_text(vulnerability.get("InstalledVersion"), "unknown"),
                    fixed_version=_text(vulnerability.get("FixedVersion"), "Not provided"),
                    target=target,
                    detail=f"{package_class}/{package_type}",
                )
            )

        for misconfiguration in result.get("Misconfigurations") or []:
            if not isinstance(misconfiguration, dict):
                continue
            cause = misconfiguration.get("CauseMetadata") or {}
            resource = _text(cause.get("Resource"), "")
            start_line = cause.get("StartLine")
            path = target
            if start_line:
                path = f"{target}:{start_line}"
            findings.append(
                _make_finding(
                    scanner,
                    "misconfiguration",
                    _text(misconfiguration.get("ID"), "UNCLASSIFIED"),
                    _text(misconfiguration.get("Severity"), "UNCLASSIFIED"),
                    policy,
                    package=resource,
                    path=target,
                    target=target,
                    detail=_text(misconfiguration.get("Title"), ""),
                )
            )

        for secret in result.get("Secrets") or []:
            if not isinstance(secret, dict):
                continue
            start_line = secret.get("StartLine")
            path = target
            if start_line:
                path = f"{target}:{start_line}"
            findings.append(
                _make_finding(
                    scanner,
                    "secret",
                    _text(secret.get("RuleID"), "UNCLASSIFIED"),
                    "HIGH",
                    policy,
                    path=target,
                    target=path,
                    detail="Trivy secret finding; secret values are deliberately omitted.",
                    exception_allowed=False,
                )
            )
    return findings


def _apply_exceptions(
    findings: list[dict[str, Any]],
    exceptions: list[dict[str, Any]],
    today: date,
) -> tuple[list[dict[str, Any]], list[str], list[str]]:
    expired_ids = sorted(
        item["exception_id"]
        for item in exceptions
        if item["status"].lower() == "approved" and item["expires"] < today
    )
    applied_ids: set[str] = set()

    for finding in findings:
        if finding["gate_action"] not in {"BLOCK", "WARN"}:
            continue
        if not finding.get("exception_allowed", True):
            continue
        matches = [
            exception
            for exception in exceptions
            if exception["created"] <= today <= exception["expires"]
            and _exception_matches(exception, finding)
        ]
        if len(matches) > 1:
            raise ValueError(
                "Multiple active exceptions match one finding; keep exceptions unambiguous."
            )
        if matches:
            exception = matches[0]
            finding["gate_action"] = "EXCEPTED"
            finding["exception_id"] = exception["exception_id"]
            applied_ids.add(exception["exception_id"])

    return findings, sorted(applied_ids), expired_ids


def _load_required_evidence(evidence_dir: Path) -> tuple[dict[str, Any], list[str]]:
    evidence: dict[str, Any] = {}
    errors: list[str] = []
    loaders = {
        "semgrep_sarif": ("semgrep", "production-semgrep.sarif", _validate_sarif),
        "gitleaks_sarif": ("gitleaks", None, _validate_sarif),
        "pip_audit": ("sca", "pip-audit.json", None),
        "trivy_filesystem": ("filesystem", "trivy-fs.json", None),
        "trivy_container": ("container", "trivy-image.json", None),
        "container_comparison": ("container", "container-remediation-comparison.json", None),
    }

    for key, (directory, filename, validator) in loaders.items():
        try:
            folder = evidence_dir / directory
            path = _find_gitleaks_sarif(folder) if filename is None else _find_one(folder, filename)
            data = _load_json(path)
            if validator:
                data = validator(data, key)
            evidence[key] = data
        except (OSError, json.JSONDecodeError, ValueError) as error:
            errors.append(f"{key}: {error}")
    return evidence, errors


def evaluate_unified_gate(
    evidence: dict[str, Any],
    evidence_errors: list[str],
    policy: dict[str, Any],
    exceptions: list[dict[str, Any]],
    job_results: dict[str, str],
    event_name: str,
    now: date | None = None,
) -> dict[str, Any]:
    today = now or datetime.now(timezone.utc).date()
    findings: list[dict[str, Any]] = []
    scanner_summaries: dict[str, dict[str, Any]] = {}

    evidence_keys = {
        "semgrep_sarif", "gitleaks_sarif", "pip_audit",
        "trivy_filesystem", "trivy_container", "container_comparison",
    }
    for missing in sorted(evidence_keys - set(evidence)):
        findings.append(
            _make_finding(
                "evidence",
                "missing-or-invalid-evidence",
                missing,
                "UNCLASSIFIED",
                policy,
                detail="Required scanner evidence is missing or invalid; release decision fails closed.",
                exception_allowed=False,
            )
        )
    for error in evidence_errors:
        findings.append(
            _make_finding(
                "evidence",
                "evidence-integrity",
                error.split(":", 1)[0],
                "UNCLASSIFIED",
                policy,
                detail=error,
                exception_allowed=False,
            )
        )

    severity_policy = policy.get("semgrep_classification_policy")
    if not isinstance(severity_policy, dict):
        raise ValueError("Unified policy must define semgrep_classification_policy.")

    parsers = [
        ("semgrep_sarif", "semgrep", lambda value: _parse_semgrep(value, severity_policy, policy)),
        ("gitleaks_sarif", "gitleaks", _parse_gitleaks),
        ("pip_audit", "python-sca", lambda value: _parse_pip_audit(value, policy)),
        ("trivy_filesystem", "trivy-filesystem", lambda value: _parse_trivy(value, "trivy-filesystem", policy)),
        ("trivy_container", "trivy-container", lambda value: _parse_trivy(value, "trivy-container", policy)),
    ]

    for evidence_key, scanner, parser in parsers:
        if evidence_key not in evidence:
            continue
        try:
            parsed = parser(evidence[evidence_key])
            findings.extend(parsed)
            scanner_summaries[scanner] = {
                "status": "LOADED",
                "finding_count": len(parsed),
            }
        except (TypeError, ValueError, KeyError) as error:
            scanner_summaries[scanner] = {
                "status": "INVALID",
                "finding_count": 0,
            }
            findings.append(
                _make_finding(
                    "evidence",
                    "invalid-scanner-output",
                    evidence_key,
                    "UNCLASSIFIED",
                    policy,
                    detail=str(error),
                    exception_allowed=False,
                )
            )

    comparison = evidence.get("container_comparison")
    if comparison is not None:
        try:
            if not isinstance(comparison, dict):
                raise ValueError("Container remediation comparison must be a JSON object.")
            checks = comparison.get("checks")
            if comparison.get("status") != "PASS" or not isinstance(checks, dict):
                raise ValueError("Container remediation comparison did not return PASS with checks.")
            failed_checks = sorted(name for name, passed in checks.items() if passed is not True)
            if failed_checks:
                raise ValueError(
                    "Container remediation comparison checks failed: " + ", ".join(failed_checks)
                )
            scanner_summaries["container-remediation"] = {
                "status": "PASS",
                "check_count": len(checks),
            }
        except (TypeError, ValueError) as error:
            scanner_summaries["container-remediation"] = {
                "status": "FAIL",
                "check_count": 0,
            }
            findings.append(
                _make_finding(
                    "container-remediation",
                    "baseline-comparison",
                    "container-remediation-policy",
                    "CRITICAL",
                    policy,
                    detail=str(error),
                    exception_allowed=False,
                )
            )

    required_jobs = list(policy.get("required_jobs", []))
    if event_name == "pull_request":
        required_jobs.append("dependency_review")
    for job in required_jobs:
        status = _text(job_results.get(job), "missing").lower()
        if status != "success":
            findings.append(
                _make_finding(
                    "pipeline",
                    "required-job",
                    job,
                    "CRITICAL",
                    policy,
                    detail=f"Required workflow job {job} completed with status {status}.",
                    exception_allowed=False,
                )
            )
    if event_name != "pull_request":
        review_status = _text(job_results.get("dependency_review"), "skipped").lower()
        if review_status not in {"success", "skipped"}:
            findings.append(
                _make_finding(
                    "pipeline",
                    "required-job",
                    "dependency_review",
                    "CRITICAL",
                    policy,
                    detail=f"Dependency Review completed with status {review_status}.",
                    exception_allowed=False,
                )
            )

    findings, applied_exceptions, expired_exceptions = _apply_exceptions(
        findings, exceptions, today
    )

    deduplicated: dict[tuple[Any, ...], dict[str, Any]] = {}
    for finding in findings:
        key = (
            finding["scanner"],
            finding["kind"],
            finding["finding_id"],
            finding["package"],
            finding["path"],
            finding["target"],
        )
        deduplicated[key] = finding
    findings = sorted(
        deduplicated.values(),
        key=lambda item: (
            item["gate_action"],
            item["scanner"],
            item["finding_id"],
            item["package"],
            item["path"],
        ),
    )

    counts = Counter(item["gate_action"] for item in findings)
    severity_counts = Counter(item["severity"] for item in findings)
    if counts.get("BLOCK", 0):
        decision = "BLOCK"
    elif counts.get("WARN", 0):
        decision = "WARN"
    else:
        decision = "PASS"

    for scanner in SCANNERS:
        if scanner not in scanner_summaries:
            scanner_summaries[scanner] = {
                "status": "MISSING",
                "finding_count": 0,
            }

    return {
        "report_title": "Unified DevSecOps Security Release Gate",
        "schema_version": "1.0",
        "generated_at_utc": datetime.now(timezone.utc).isoformat(),
        "decision": decision,
        "repository": "mailbkumar30/devsecops-security-pipeline",
        "event_name": event_name,
        "policy_name": policy.get("policy_name", "Unified security release policy"),
        "policy_version": policy.get("policy_version", "unknown"),
        "summary": {
            "finding_count": len(findings),
            "blocking_count": counts.get("BLOCK", 0),
            "warning_count": counts.get("WARN", 0),
            "informational_count": counts.get("INFO", 0),
            "excepted_count": counts.get("EXCEPTED", 0),
            "severity_counts": {key: severity_counts.get(key, 0) for key in (
                "CRITICAL", "HIGH", "MEDIUM", "LOW", "UNKNOWN", "UNCLASSIFIED"
            )},
        },
        "scanner_summaries": scanner_summaries,
        "job_results": job_results,
        "required_evidence_errors": evidence_errors,
        "exceptions": {
            "applied": applied_exceptions,
            "expired": expired_exceptions,
            "active_registry_entries": sum(
                1 for item in exceptions
                if item["status"].lower() == "approved" and item["created"] <= today <= item["expires"]
            ),
        },
        "findings": findings,
        "scope": {
            "included": [
                "Production Semgrep SARIF",
                "Gitleaks full-history SARIF",
                "Python pip-audit dependency report",
                "Trivy filesystem vulnerabilities, secrets and misconfigurations",
                "Trivy container image vulnerabilities",
                "Container remediation baseline comparison",
            ],
            "excluded": [
                "security_lab/ training specimens from Trivy filesystem release findings",
                "Intentionally vulnerable OWASP ZAP DAST training target findings",
                "Semgrep training-lab and API-remediation fixture SARIF",
            ],
            "note": (
                "DAST remains a required validation job, but its intentionally vulnerable localhost target "
                "is not the deployable application and its expected findings are excluded from the release decision."
            ),
        },
        "policy": {
            "severity_actions": policy.get("severity_actions", {}),
            "python_sca_action": "BLOCK on any known vulnerability",
            "gitleaks_action": "BLOCK on every detected secret; secret exceptions are prohibited",
            "missing_or_invalid_evidence": "BLOCK",
            "container_remediation_comparison": "Must PASS; aggregate comparison failures cannot be excepted",
            "fail_on_warning": bool(policy.get("fail_on_warning", False)),
        },
    }


def write_reports(report: dict[str, Any], output_dir: Path) -> tuple[Path, Path]:
    output_dir.mkdir(parents=True, exist_ok=True)
    json_path = output_dir / "unified-release-gate.json"
    markdown_path = output_dir / "unified-release-gate.md"
    json_path.write_text(
        json.dumps(report, indent=2, sort_keys=True) + "\n",
        encoding="utf-8",
    )

    summary = report["summary"]
    lines = [
        "# Unified DevSecOps Security Release Gate",
        "",
        f"- Generated (UTC): {report['generated_at_utc']}",
        f"- Event: {report['event_name']}",
        f"- Policy: {report['policy_name']} (version {report['policy_version']})",
        f"- **Decision: {report['decision']}**",
        "",
        "## Decision summary",
        "",
        f"- Findings: **{summary['finding_count']}**",
        f"- Blocking: **{summary['blocking_count']}**",
        f"- Warnings: **{summary['warning_count']}**",
        f"- Informational: **{summary['informational_count']}**",
        f"- Approved exceptions applied: **{summary['excepted_count']}**",
        "",
        "| Scanner / control | Evidence status | Findings / checks |",
        "|---|---|---:|",
    ]
    for scanner, item in sorted(report["scanner_summaries"].items()):
        lines.append(
            f"| {scanner} | {item['status']} | {item.get('finding_count', item.get('check_count', 0))} |"
        )

    lines.extend(["", "## Workflow job results", "", "| Job | Result |", "|---|---|"])
    for job, status in sorted(report["job_results"].items()):
        lines.append(f"| {job} | {status} |")

    lines.extend([
        "",
        "## Findings",
        "",
        "| Gate action | Severity | Scanner | Type | Finding | Package | Location |",
        "|---|---|---|---|---|---|---|",
    ])
    if report["findings"]:
        for item in report["findings"]:
            location = item["path"] or item["target"] or "—"
            package = item["package"] or "—"
            lines.append(
                "| "
                + " | ".join(str(value).replace("|", "\\|").replace("\n", " ") for value in (
                    item["gate_action"],
                    item["severity"],
                    item["scanner"],
                    item["kind"],
                    item["finding_id"],
                    package,
                    location,
                ))
                + " |"
            )
    else:
        lines.append("| PASS | — | — | — | No release-scope findings | — | — |")

    lines.extend([
        "",
        "## Exception registry",
        "",
        f"- Active approved entries: {report['exceptions']['active_registry_entries']}",
        f"- Applied: {', '.join(report['exceptions']['applied']) or 'none'}",
        f"- Expired: {', '.join(report['exceptions']['expired']) or 'none'}",
        "- Exceptions are exact-match, time-bound and documented with owner, approver, rationale and compensating control.",
        "- Gitleaks secrets, missing/invalid evidence, failed required jobs and failed container-baseline comparisons cannot be excepted.",
        "",
        "## Evidence integrity",
        "",
    ])
    if report["required_evidence_errors"]:
        lines.extend(f"- BLOCK: {error}" for error in report["required_evidence_errors"])
    else:
        lines.append("All required scanner evidence files were present and valid.")

    lines.extend([
        "",
        "## Scope",
        "",
        report["scope"]["note"],
        "",
        "Security findings are risk signals for triage, not automatic proof of exploitability. A PASS means the configured policy and required checks passed for this run; it is not a guarantee that the software is vulnerability-free.",
        "",
        "## Policy actions",
        "",
        "- Critical and High: block.",
        "- Medium: warn by default; may be configured to fail the gate.",
        "- Low: informational.",
        "- Unknown or unclassified: block (fail closed).",
        "- Any known Python dependency vulnerability: block.",
        "- Any detected secret: block.",
        "- Missing or malformed evidence: block.",
        "",
    ])
    markdown_path.write_text("\n".join(lines), encoding="utf-8")
    return json_path, markdown_path


def main() -> int:
    parser = argparse.ArgumentParser(
        description="Aggregate scanner evidence into one policy-based release decision."
    )
    parser.add_argument("--evidence-dir", type=Path, required=True)
    parser.add_argument("--policy", type=Path, required=True)
    parser.add_argument("--exceptions", type=Path, required=True)
    parser.add_argument("--jobs-json", required=True)
    parser.add_argument("--event-name", required=True)
    parser.add_argument("--output-dir", type=Path, default=Path("reports/unified-gate"))
    args = parser.parse_args()

    try:
        policy = _load_json(args.policy)
        exception_data = _load_json(args.exceptions)
        exception_controls = policy.get("exception_controls", {})
        maximum_duration_days = int(exception_controls.get("maximum_duration_days", 90))
        exceptions = _load_exceptions(exception_data, maximum_duration_days)
        job_results = json.loads(args.jobs_json)
        if not isinstance(job_results, dict):
            raise ValueError("Workflow job results must be a JSON object.")
        evidence_dir = args.evidence_dir
        evidence, errors = _load_required_evidence(evidence_dir)
        report = evaluate_unified_gate(
            evidence,
            errors,
            policy,
            exceptions,
            {str(key): str(value) for key, value in job_results.items()},
            args.event_name,
        )
        json_path, markdown_path = write_reports(report, args.output_dir)
    except (OSError, json.JSONDecodeError, ValueError, TypeError, KeyError) as error:
        print(f"ERROR: unable to evaluate unified release policy: {error}", file=sys.stderr)
        return 2

    print(
        "Unified release gate: "
        f"{report['decision']} | "
        f"findings={report['summary']['finding_count']} | "
        f"blocking={report['summary']['blocking_count']} | "
        f"warnings={report['summary']['warning_count']} | "
        f"excepted={report['summary']['excepted_count']}"
    )
    print(f"JSON report: {json_path}")
    print(f"Markdown report: {markdown_path}")

    if report["decision"] == "BLOCK":
        return 1
    if report["decision"] == "WARN" and policy.get("fail_on_warning", False):
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

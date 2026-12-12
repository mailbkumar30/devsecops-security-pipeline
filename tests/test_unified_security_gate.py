from __future__ import annotations

from datetime import date

from scripts.unified_security_gate import (
    _load_exceptions,
    evaluate_unified_gate,
)


def policy():
    return {
        "policy_name": "Test unified release policy",
        "policy_version": "1.0",
        "severity_actions": {
            "CRITICAL": "BLOCK",
            "HIGH": "BLOCK",
            "MEDIUM": "WARN",
            "LOW": "INFO",
            "UNKNOWN": "BLOCK",
            "UNCLASSIFIED": "BLOCK",
        },
        "required_jobs": ["tests", "sast", "secret_scan", "filesystem_scan", "container_scan", "dast", "sca"],
        "excluded_filesystem_paths": ["security_lab/", "tests/"],
        "semgrep_classification_policy": {
            "policy_name": "Semgrep test classification",
            "policy_version": "1.0",
            "blocking_severities": ["CRITICAL", "HIGH"],
            "warning_severities": ["MEDIUM"],
            "informational_severities": ["LOW"],
            "unclassified_action": "BLOCK",
            "fail_on_warning": False,
            "score_bands": {"critical_min": 9, "high_min": 7, "medium_min": 4},
            "sarif_level_mapping": {"error": "HIGH", "warning": "MEDIUM", "note": "LOW"},
            "rule_severity_overrides": {"dangerous-eval": "HIGH"},
        },
    }


def clean_evidence():
    return {
        "semgrep_sarif": {"version": "2.1.0", "runs": [{"tool": {"driver": {"name": "Semgrep", "rules": []}}, "results": []}]},
        "gitleaks_sarif": {"version": "2.1.0", "runs": [{"tool": {"driver": {"name": "gitleaks", "rules": []}}, "results": []}]},
        "pip_audit": {"dependencies": [{"name": "pytest", "version": "9.2.0", "vulns": []}], "fixes": []},
        "trivy_filesystem": {"Results": [{"Target": "app/main.py", "Class": "lang-pkgs", "Type": "python-pkg", "Vulnerabilities": [], "Misconfigurations": [], "Secrets": []}]},
        "trivy_container": {"Results": [{"Target": "wolfi", "Class": "os-pkgs", "Type": "wolfi", "Vulnerabilities": [], "Misconfigurations": [], "Secrets": []}]},
        "container_comparison": {"status": "PASS", "checks": {"no_new_high": True, "total_reduced": True}},
    }


def passing_jobs():
    return {
        "tests": "success",
        "sast": "success",
        "secret_scan": "success",
        "filesystem_scan": "success",
        "container_scan": "success",
        "dast": "success",
        "sca": "success",
        "dependency_review": "skipped",
    }


def sarif_with_result(rule_id="dangerous-eval", level="none", score=None, path="app/main.py"):
    props = {}
    if score is not None:
        props["security-severity"] = str(score)
    return {
        "version": "2.1.0",
        "runs": [{
            "tool": {"driver": {"name": "Semgrep", "rules": [{"id": rule_id, "properties": props}]}},
            "results": [{
                "ruleId": rule_id,
                "level": level,
                "message": {"text": "synthetic test finding"},
                "locations": [{"physicalLocation": {
                    "artifactLocation": {"uri": path},
                    "region": {"startLine": 10},
                }}],
            }],
        }],
    }


def test_clean_evidence_passes():
    report = evaluate_unified_gate(clean_evidence(), [], policy(), [], passing_jobs(), "push", date(2026, 12, 12))
    assert report["decision"] == "PASS"
    assert report["summary"]["finding_count"] == 0


def test_semgrep_high_finding_blocks():
    evidence = clean_evidence()
    evidence["semgrep_sarif"] = sarif_with_result()
    report = evaluate_unified_gate(evidence, [], policy(), [], passing_jobs(), "push", date(2026, 12, 12))
    assert report["decision"] == "BLOCK"
    assert report["findings"][0]["scanner"] == "semgrep"


def test_gitleaks_secret_always_blocks():
    evidence = clean_evidence()
    evidence["gitleaks_sarif"] = sarif_with_result("AWSSecretAccessKey", path="src/config.py")
    report = evaluate_unified_gate(evidence, [], policy(), [], passing_jobs(), "push", date(2026, 12, 12))
    assert report["decision"] == "BLOCK"
    secret = next(item for item in report["findings"] if item["scanner"] == "gitleaks")
    assert secret["gate_action"] == "BLOCK"
    assert secret["exception_allowed"] is False
    assert "synthetic test finding" not in str(secret)


def test_python_sca_any_vulnerability_blocks():
    evidence = clean_evidence()
    evidence["pip_audit"]["dependencies"][0]["vulns"] = [
        {"id": "PYSEC-2026-1", "aliases": ["CVE-2026-0001"], "fix_versions": ["2.0"]}
    ]
    report = evaluate_unified_gate(evidence, [], policy(), [], passing_jobs(), "push", date(2026, 12, 12))
    assert report["decision"] == "BLOCK"
    sca = next(item for item in report["findings"] if item["scanner"] == "python-sca")
    assert sca["finding_id"] == "CVE-2026-0001"
    assert sca["gate_action"] == "BLOCK"


def test_trivy_high_blocks_and_medium_warns():
    evidence = clean_evidence()
    evidence["trivy_filesystem"]["Results"][0]["Vulnerabilities"] = [
        {"VulnerabilityID": "CVE-2026-0002", "PkgName": "openssl", "InstalledVersion": "1.0", "Severity": "HIGH"},
        {"VulnerabilityID": "CVE-2026-0003", "PkgName": "libc", "InstalledVersion": "1.0", "Severity": "MEDIUM"},
    ]
    report = evaluate_unified_gate(evidence, [], policy(), [], passing_jobs(), "push", date(2026, 12, 12))
    actions = {item["finding_id"]: item["gate_action"] for item in report["findings"]}
    assert report["decision"] == "BLOCK"
    assert actions["CVE-2026-0002"] == "BLOCK"
    assert actions["CVE-2026-0003"] == "WARN"


def test_filesystem_training_fixtures_are_excluded():
    evidence = clean_evidence()
    evidence["trivy_filesystem"]["Results"].append({
        "Target": "security_lab/api_vulnerable.py",
        "Class": "secret",
        "Type": "secret",
        "Secrets": [{"RuleID": "generic-api-key", "Severity": "HIGH", "StartLine": 4}],
    })
    report = evaluate_unified_gate(evidence, [], policy(), [], passing_jobs(), "push", date(2026, 12, 12))
    assert report["decision"] == "PASS"
    assert not any(item["scanner"] == "trivy-filesystem" for item in report["findings"])


def test_unclassified_trivy_finding_blocks():
    evidence = clean_evidence()
    evidence["trivy_container"]["Results"][0]["Vulnerabilities"] = [
        {"VulnerabilityID": "CVE-2026-0004", "PkgName": "openssl", "Severity": "NOT_SET"}
    ]
    report = evaluate_unified_gate(evidence, [], policy(), [], passing_jobs(), "push", date(2026, 12, 12))
    item = next(item for item in report["findings"] if item["finding_id"] == "CVE-2026-0004")
    assert item["severity"] == "UNCLASSIFIED"
    assert item["gate_action"] == "BLOCK"


def test_missing_evidence_fails_closed():
    evidence = clean_evidence()
    del evidence["gitleaks_sarif"]
    report = evaluate_unified_gate(evidence, ["gitleaks_sarif: missing"], policy(), [], passing_jobs(), "push", date(2026, 12, 12))
    assert report["decision"] == "BLOCK"
    assert report["summary"]["blocking_count"] >= 1


def test_failed_required_job_blocks_even_if_findings_are_clean():
    jobs = passing_jobs()
    jobs["tests"] = "failure"
    report = evaluate_unified_gate(clean_evidence(), [], policy(), [], jobs, "push", date(2026, 12, 12))
    assert report["decision"] == "BLOCK"
    assert any(item["kind"] == "required-job" for item in report["findings"])


def test_dependency_review_must_pass_on_pull_request():
    jobs = passing_jobs()
    jobs["dependency_review"] = "failure"
    report = evaluate_unified_gate(clean_evidence(), [], policy(), [], jobs, "pull_request", date(2026, 12, 12))
    assert report["decision"] == "BLOCK"


def test_medium_warning_does_not_block_by_default():
    evidence = clean_evidence()
    evidence["semgrep_sarif"] = sarif_with_result("medium-warning", level="warning", path="app/main.py")
    report = evaluate_unified_gate(evidence, [], policy(), [], passing_jobs(), "push", date(2026, 12, 12))
    assert report["decision"] == "WARN"
    assert report["summary"]["warning_count"] == 1


def test_valid_exception_suppresses_only_exact_finding_until_expiry():
    evidence = clean_evidence()
    evidence["semgrep_sarif"] = sarif_with_result()
    registry = _load_exceptions({
        "schema_version": "1.0",
        "exceptions": [{
            "exception_id": "EXC-001",
            "scanner": "semgrep",
            "finding_id": "dangerous-eval",
            "path": "app/main.py",
            "justification": "Temporary migration dependency; replacement is scheduled.",
            "compensating_control": "The route is disabled behind an access-controlled feature flag.",
            "owner": "Application owner",
            "approver": "Security reviewer",
            "created_at": "2026-12-01",
            "expires_at": "2026-12-20",
            "status": "approved",
        }],
    })
    report = evaluate_unified_gate(evidence, [], policy(), registry, passing_jobs(), "push", date(2026, 12, 12))
    assert report["decision"] == "PASS"
    assert report["summary"]["excepted_count"] == 1
    assert report["exceptions"]["applied"] == ["EXC-001"]


def test_expired_exception_does_not_suppress_finding():
    evidence = clean_evidence()
    evidence["semgrep_sarif"] = sarif_with_result()
    registry = _load_exceptions({
        "schema_version": "1.0",
        "exceptions": [{
            "exception_id": "EXC-EXPIRED",
            "scanner": "semgrep",
            "finding_id": "dangerous-eval",
            "path": "app/main.py",
            "justification": "Temporary documented exception.",
            "compensating_control": "Route disabled for untrusted users.",
            "owner": "Application owner",
            "approver": "Security reviewer",
            "created_at": "2026-11-01",
            "expires_at": "2026-12-01",
            "status": "approved",
        }],
    })
    report = evaluate_unified_gate(evidence, [], policy(), registry, passing_jobs(), "push", date(2026, 12, 12))
    assert report["decision"] == "BLOCK"
    assert report["exceptions"]["expired"] == ["EXC-EXPIRED"]


def test_gitleaks_exception_is_rejected():
    try:
        _load_exceptions({
            "schema_version": "1.0",
            "exceptions": [{
                "exception_id": "EXC-SECRET",
                "scanner": "gitleaks",
                "finding_id": "generic-secret",
                "path": "app/config.py",
                "justification": "Just a test.",
                "compensating_control": "Rotate credentials.",
                "owner": "Application owner",
                "approver": "Security reviewer",
                "created_at": "2026-12-01",
                "expires_at": "2026-12-20",
                "status": "approved",
            }],
        })
    except ValueError as error:
        assert "cannot be exceptioned" in str(error)
    else:
        raise AssertionError("Gitleaks exceptions must be rejected")


def test_failed_container_comparison_blocks():
    evidence = clean_evidence()
    evidence["container_comparison"]["status"] = "FAIL"
    report = evaluate_unified_gate(evidence, [], policy(), [], passing_jobs(), "push", date(2026, 12, 12))
    assert report["decision"] == "BLOCK"
    assert any(item["scanner"] == "container-remediation" for item in report["findings"])



def test_exception_duration_cannot_exceed_policy_maximum():
    try:
        _load_exceptions({
            "schema_version": "1.0",
            "exceptions": [{
                "exception_id": "EXC-TOO-LONG",
                "scanner": "semgrep",
                "finding_id": "dangerous-eval",
                "path": "app/main.py",
                "justification": "Temporary documented exception.",
                "compensating_control": "Route disabled pending removal.",
                "owner": "Application owner",
                "approver": "Security reviewer",
                "created_at": "2026-01-01",
                "expires_at": "2026-04-02",
                "status": "approved",
            }],
        }, maximum_duration_days=90)
    except ValueError as error:
        assert "90-day maximum duration" in str(error)
    else:
        raise AssertionError("Exception lasting more than 90 days must be rejected")

from __future__ import annotations

from scripts.compare_container_scans import compare_scans, load_current_report


def baseline():
    return {
        "baseline_name": "pre-remediation",
        "baseline_commit": "abc123",
        "baseline_image": "demo:abc123",
        "base_image": "python:3.12-slim-trixie",
        "scanned_at_utc": "2026-12-12T09:53:40Z",
        "finding_count": 3,
        "severity_counts": {
            "CRITICAL": 0, "HIGH": 1, "MEDIUM": 1, "LOW": 1, "UNKNOWN": 0
        },
        "high_critical_findings": [
            ["CVE-2026-0001", "openssl", "os-pkgs", "debian"]
        ],
        "pip_findings": ["CVE-2026-0002"],
    }


def policy():
    return {
        "require_total_findings_reduced": True,
        "block_on_new_critical_or_high": True,
        "block_if_critical_high_total_increases": True,
        "require_no_pip_findings": True,
        "require_no_setuptools_findings": True,
    }


def current(*vulnerabilities):
    results = []
    for vuln in vulnerabilities:
        results.append({
            "Target": "demo:new",
            "Class": vuln.get("class", "os-pkgs"),
            "Type": vuln.get("type", "debian"),
            "Vulnerabilities": [{
                "VulnerabilityID": vuln["id"],
                "PkgName": vuln["package"],
                "InstalledVersion": vuln.get("version", "2.0"),
                "Severity": vuln.get("severity", "LOW"),
            }],
        })
    return {"ArtifactName": "demo:new", "Results": results}


def test_comparison_passes_after_net_reduction_and_pip_and_high_resolved():
    result = compare_scans(
        baseline(),
        current({"id": "CVE-2026-0003", "package": "libc6", "severity": "LOW"}),
        policy(),
    )
    assert result["status"] == "PASS"
    assert result["delta"]["net_finding_reduction"] == 2
    assert result["delta"]["resolved_high_critical_count"] == 1
    assert result["current"]["pip_finding_count"] == 0


def test_comparison_blocks_new_high_finding():
    result = compare_scans(
        baseline(),
        current(
            {"id": "CVE-2026-0001", "package": "openssl", "severity": "HIGH"},
            {"id": "CVE-2026-9999", "package": "new-package", "severity": "HIGH"},
        ),
        policy(),
    )
    assert result["status"] == "FAIL"
    assert result["checks"]["no_new_critical_or_high_findings"] is False


def test_comparison_blocks_new_critical_finding():
    result = compare_scans(
        baseline(),
        current({"id": "CVE-2026-9998", "package": "new-package", "severity": "CRITICAL"}),
        policy(),
    )
    assert result["status"] == "FAIL"
    assert result["checks"]["no_new_critical_or_high_findings"] is False


def test_comparison_blocks_when_total_findings_do_not_reduce():
    result = compare_scans(
        baseline(),
        current(
            {"id": "CVE-2026-0001", "package": "openssl", "severity": "HIGH"},
            {"id": "CVE-2026-0002", "package": "pip", "severity": "MEDIUM", "class": "lang-pkgs", "type": "python-pkg"},
            {"id": "CVE-2026-0003", "package": "libc6", "severity": "LOW"},
        ),
        policy(),
    )
    assert result["status"] == "FAIL"
    assert result["checks"]["total_findings_reduced"] is False


def test_comparison_blocks_if_pip_still_has_known_findings():
    result = compare_scans(
        baseline(),
        current({"id": "CVE-2026-0002", "package": "pip", "severity": "MEDIUM", "class": "lang-pkgs", "type": "python-pkg"}),
        policy(),
    )
    assert result["status"] == "FAIL"
    assert result["checks"]["bundled_pip_has_no_known_vulnerabilities"] is False


def test_current_findings_deduplicate_by_advisory_and_package():
    report = {
        "Results": [{
            "Class": "os-pkgs",
            "Type": "debian",
            "Target": "image",
            "Vulnerabilities": [
                {"VulnerabilityID": "CVE-2026-0001", "PkgName": "openssl", "Severity": "HIGH", "InstalledVersion": "3.0"},
                {"VulnerabilityID": "CVE-2026-0001", "PkgName": "openssl", "Severity": "HIGH", "InstalledVersion": "3.1"},
            ],
        }],
    }
    assert len(load_current_report(report)) == 1


def test_package_version_change_does_not_create_a_new_high_finding():
    result = compare_scans(
        baseline(),
        current({"id": "CVE-2026-0001", "package": "openssl", "version": "3.1", "severity": "HIGH"}),
        policy(),
    )
    assert result["delta"]["introduced_high_critical_count"] == 0
    assert result["delta"]["persistent_high_critical_count"] == 1



def test_high_to_medium_severity_change_is_persistent_not_resolved():
    result = compare_scans(
        baseline(),
        current(
            {
                "id": "CVE-2026-0001",
                "package": "openssl",
                "severity": "MEDIUM",
            },
        ),
        policy(),
    )
    assert result["delta"]["resolved_high_critical_count"] == 0
    assert result["delta"]["persistent_high_critical_count"] == 1
    assert result["delta"]["introduced_high_critical_count"] == 0


def test_comparison_blocks_if_setuptools_has_known_findings():
    result = compare_scans(
        baseline(),
        current({
            "id": "CVE-2025-47273",
            "package": "setuptools",
            "severity": "HIGH",
            "class": "lang-pkgs",
            "type": "python-pkg",
        }),
        policy(),
    )
    assert result["status"] == "FAIL"
    assert result["checks"]["bundled_setuptools_has_no_known_vulnerabilities"] is False

from __future__ import annotations

from scripts.compare_container_scans import compare_scans, load_current_report, load_runtime_inventory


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
        "require_pip_absent_from_runtime_sbom": True,
        "require_setuptools_absent_from_runtime_sbom": True,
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


def sbom(*names):
    return {
        "bomFormat": "CycloneDX",
        "specVersion": "1.6",
        "components": [
            {"type": "library", "name": name, "version": "1.0", "purl": f"pkg:pypi/{name}@1.0"}
            for name in names
        ],
    }


def test_comparison_passes_after_net_reduction_and_runtime_tool_removal():
    result = compare_scans(
        baseline(),
        current({"id": "CVE-2026-0003", "package": "libc6", "severity": "LOW"}),
        sbom("python3", "libc6"),
        policy(),
    )
    assert result["status"] == "PASS"
    assert result["delta"]["net_finding_reduction"] == 2
    assert result["delta"]["resolved_high_critical_count"] == 1
    assert result["runtime_inventory"]["pip_components"] == []
    assert result["runtime_inventory"]["setuptools_components"] == []


def test_comparison_blocks_new_high_finding():
    result = compare_scans(
        baseline(),
        current(
            {"id": "CVE-2026-0001", "package": "openssl", "severity": "HIGH"},
            {"id": "CVE-2026-9999", "package": "new-package", "severity": "HIGH"},
        ),
        sbom("python3"),
        policy(),
    )
    assert result["status"] == "FAIL"
    assert result["checks"]["no_new_critical_or_high_findings"] is False


def test_comparison_blocks_new_critical_finding():
    result = compare_scans(
        baseline(),
        current({"id": "CVE-2026-9998", "package": "new-package", "severity": "CRITICAL"}),
        sbom("python3"),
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
        sbom("python3"),
        policy(),
    )
    assert result["status"] == "FAIL"
    assert result["checks"]["total_findings_reduced"] is False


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
        sbom("python3"),
        policy(),
    )
    assert result["delta"]["introduced_high_critical_count"] == 0
    assert result["delta"]["persistent_high_critical_count"] == 1


def test_high_to_medium_severity_change_is_persistent_not_resolved():
    result = compare_scans(
        baseline(),
        current({"id": "CVE-2026-0001", "package": "openssl", "severity": "MEDIUM"}),
        sbom("python3"),
        policy(),
    )
    assert result["delta"]["resolved_high_critical_count"] == 0
    assert result["delta"]["persistent_high_critical_count"] == 1
    assert result["delta"]["introduced_high_critical_count"] == 0


def test_inventory_blocks_pip_component_even_when_not_vulnerable():
    inventory = load_runtime_inventory(sbom("pip", "python3"))
    result = compare_scans(baseline(), current(), sbom("pip", "python3"), policy())
    assert inventory["pip_components"][0]["name"] == "pip"
    assert result["status"] == "FAIL"
    assert result["checks"]["pip_absent_from_runtime_sbom"] is False


def test_inventory_blocks_setuptools_component_even_when_not_vulnerable():
    inventory = load_runtime_inventory(sbom("setuptools", "python3"))
    result = compare_scans(baseline(), current(), sbom("setuptools", "python3"), policy())
    assert inventory["setuptools_components"][0]["name"] == "setuptools"
    assert result["status"] == "FAIL"
    assert result["checks"]["setuptools_absent_from_runtime_sbom"] is False


def test_debian_python_package_purl_is_recognized_when_present():
    inventory = load_runtime_inventory({
        "bomFormat": "CycloneDX",
        "components": [
            {"name": "python3-pip", "purl": "pkg:deb/debian/python3-pip@23.0.1"},
            {"name": "python3-setuptools", "purl": "pkg:deb/debian/python3-setuptools@66.1"},
        ],
    })
    assert len(inventory["pip_components"]) == 1
    assert len(inventory["setuptools_components"]) == 1

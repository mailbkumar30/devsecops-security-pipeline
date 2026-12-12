from __future__ import annotations

from scripts.verify_sca_fixture import EXPECTED_CVE, find_expected_vulnerability, verify_report
from scripts.generate_sca_report import build_assessment, summarize_audit


def test_expected_cve_detected_from_pip_audit_alias():
    report = [{
        "name": "urllib3",
        "version": "1.26.4",
        "vulns": [{
            "id": "PYSEC-2021-108",
            "aliases": [EXPECTED_CVE, "GHSA-q2q7-5pp4-w6pg"],
            "fix_versions": ["1.26.5"],
        }],
    }]
    matches = find_expected_vulnerability(report)
    assert len(matches) == 1
    assert matches[0]["fixed_versions"] == "1.26.5"
    assert verify_report(report)["status"] == "PASS"


def test_fixture_verification_fails_without_expected_cve():
    report = [{
        "name": "urllib3",
        "version": "1.26.4",
        "vulns": [{"id": "OTHER-ID", "aliases": ["CVE-2099-0001"]}],
    }]
    assert verify_report(report)["status"] == "FAIL"


def test_fixture_verification_requires_expected_package_version():
    report = [{
        "name": "urllib3",
        "version": "1.26.5",
        "vulns": [{"id": "PYSEC-2021-108", "aliases": [EXPECTED_CVE]}],
    }]
    assert find_expected_vulnerability(report) == []


def test_sca_audit_counts_packages_and_vulnerabilities():
    report = [
        {"name": "pytest", "version": "8.3.0", "vulns": []},
        {"name": "transitive-package", "version": "1.0.0", "vulns": [{"id": "CVE-2025-0001"}]},
    ]
    summary = summarize_audit(report)
    assert summary["dependency_count"] == 2
    assert summary["vulnerability_count"] == 1


def test_sca_assessment_requires_clean_application_and_detected_fixture():
    result = build_assessment(
        [{"name": "pytest", "version": "8.3.0", "vulns": []}],
        {"bomFormat": "CycloneDX", "specVersion": "1.6", "components": [{"name": "pytest"}]},
        {"status": "PASS", "detected": True, "expected_package": "urllib3",
         "expected_version": "1.26.4", "expected_cve": EXPECTED_CVE},
    )
    assert result["status"] == "PASS"


def test_sca_assessment_blocks_when_application_has_vulnerability():
    result = build_assessment(
        [{"name": "bad-package", "version": "0.1", "vulns": [{"id": "CVE-2025-1"}]}],
        {"bomFormat": "CycloneDX", "specVersion": "1.6", "components": [{"name": "bad-package"}]},
        {"status": "PASS", "detected": True, "expected_package": "urllib3",
         "expected_version": "1.26.4", "expected_cve": EXPECTED_CVE},
    )
    assert result["status"] == "FAIL"


def test_duplicate_advisory_records_are_deduplicated():
    vuln = {
        "id": "PYSEC-2021-108",
        "aliases": [EXPECTED_CVE],
        "fix_versions": ["1.26.5"],
    }
    report = [
        {"name": "urllib3", "version": "1.26.4", "vulns": [vuln, dict(vuln)]}
    ]
    assert len(find_expected_vulnerability(report)) == 1

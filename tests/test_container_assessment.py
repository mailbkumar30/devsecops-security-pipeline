from __future__ import annotations

from scripts.generate_container_assessment import build_assessment, parse_trivy_findings, write_reports


def sample_scan():
    return {
        "ArtifactName": "devsecops-demo:abc123",
        "ArtifactType": "container_image",
        "Metadata": {
            "OS": {"Family": "debian", "Name": "12.5"},
            "ImageConfig": {"architecture": "amd64"},
            "ImageID": "sha256:abc123",
        },
        "Results": [
            {
                "Target": "debian:12",
                "Class": "os-pkgs",
                "Type": "debian",
                "Vulnerabilities": [
                    {
                        "VulnerabilityID": "CVE-2025-0001",
                        "PkgName": "libexpat1",
                        "InstalledVersion": "2.5.0",
                        "FixedVersion": "2.6.0",
                        "Severity": "HIGH",
                        "PrimaryURL": "https://example.invalid/CVE-2025-0001",
                    }
                ],
            },
            {
                "Target": "usr/local/lib/python3.12/site-packages",
                "Class": "lang-pkgs",
                "Type": "python-pkg",
                "Vulnerabilities": [
                    {
                        "VulnerabilityID": "CVE-2025-0002",
                        "PkgName": "sample-lib",
                        "InstalledVersion": "1.0.0",
                        "FixedVersion": "",
                        "Severity": "MEDIUM",
                    }
                ],
            },
        ],
    }


def sample_sbom():
    return {
        "bomFormat": "CycloneDX",
        "specVersion": "1.6",
        "components": [
            {"type": "library", "name": "libexpat1", "version": "2.5.0"},
            {"type": "library", "name": "sample-lib", "version": "1.0.0"},
        ],
    }


def test_container_assessment_counts_os_and_language_findings():
    result = build_assessment(sample_scan(), sample_sbom(), "devsecops-demo:abc123")
    assert result["summary"]["vulnerability_count"] == 2
    assert result["summary"]["severity_counts"]["HIGH"] == 1
    assert result["summary"]["severity_counts"]["MEDIUM"] == 1
    assert result["summary"]["findings_by_package_class"] == {
        "lang-pkgs": 1,
        "os-pkgs": 1,
    }
    assert result["review_status"] == "REVIEW_REQUIRED"


def test_container_assessment_deduplicates_same_finding():
    scan = sample_scan()
    duplicate = dict(scan["Results"][0]["Vulnerabilities"][0])
    scan["Results"][0]["Vulnerabilities"].append(duplicate)
    result = build_assessment(scan, sample_sbom(), "devsecops-demo:abc123")
    assert result["summary"]["vulnerability_count"] == 2


def test_container_assessment_accepts_clean_image_report():
    scan = sample_scan()
    for item in scan["Results"]:
        item["Vulnerabilities"] = []
    result = build_assessment(scan, sample_sbom(), "devsecops-demo:abc123")
    assert result["summary"]["vulnerability_count"] == 0
    assert result["review_status"] == "NO_KNOWN_VULNERABILITIES"


def test_container_assessment_rejects_non_cyclonedx_sbom():
    try:
        build_assessment(sample_scan(), {"bomFormat": "SPDX", "components": [{}]}, "image:tag")
    except ValueError as error:
        assert "CycloneDX" in str(error)
    else:
        raise AssertionError("Non-CycloneDX SBOM should be rejected")


def test_container_assessment_writes_json_and_markdown(tmp_path):
    result = build_assessment(sample_scan(), sample_sbom(), "devsecops-demo:abc123")
    json_path, markdown_path = write_reports(tmp_path, result)
    assert json_path.is_file()
    assert markdown_path.is_file()
    assert "CVE-2025-0001" in markdown_path.read_text(encoding="utf-8")

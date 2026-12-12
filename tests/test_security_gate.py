import json

from scripts.security_gate import evaluate_sarif, score_to_severity


POLICY = {
    "policy_name": "Test policy",
    "policy_version": "1.0",
    "blocking_severities": ["CRITICAL", "HIGH"],
    "warning_severities": ["MEDIUM"],
    "informational_severities": ["LOW"],
    "unclassified_action": "BLOCK",
    "fail_on_warning": False,
    "score_bands": {
        "critical_min": 9.0,
        "high_min": 7.0,
        "medium_min": 4.0,
    },
    "sarif_level_mapping": {
        "error": "HIGH",
        "warning": "MEDIUM",
        "note": "LOW",
    },
    "rule_severity_overrides": {
        "demo-high-rule": "HIGH",
        "demo-medium-rule": "MEDIUM",
    },
}


def sarif_result(rule_id, level="none", score=None):
    properties = {}
    if score is not None:
        properties["security-severity"] = str(score)

    rule = {"id": rule_id, "properties": properties}
    result = {
        "ruleId": rule_id,
        "level": level,
        "message": {"text": "Synthetic test finding; not a real vulnerability."},
        "locations": [
            {
                "physicalLocation": {
                    "artifactLocation": {"uri": "tests/fixtures/example.py"},
                    "region": {"startLine": 12},
                }
            }
        ],
    }
    return {
        "version": "2.1.0",
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "runs": [
            {
                "tool": {"driver": {"name": "SyntheticTestScanner", "rules": [rule]}},
                "results": [result],
            }
        ],
    }


def test_empty_scan_passes():
    sarif = {
        "version": "2.1.0",
        "runs": [{"tool": {"driver": {"name": "Test", "rules": []}}, "results": []}],
    }
    report = evaluate_sarif(sarif, POLICY)
    assert report["decision"] == "PASS"
    assert report["total_findings"] == 0


def test_critical_numeric_score_blocks():
    report = evaluate_sarif(sarif_result("critical-rule", score=9.8), POLICY)
    assert report["decision"] == "BLOCK"
    assert report["findings"][0]["severity"] == "CRITICAL"
    assert report["blocking_count"] == 1


def test_high_rule_override_blocks():
    report = evaluate_sarif(sarif_result("demo-high-rule"), POLICY)
    assert report["decision"] == "BLOCK"
    assert report["findings"][0]["severity"] == "HIGH"


def test_medium_rule_override_warns_without_blocking():
    report = evaluate_sarif(sarif_result("demo-medium-rule"), POLICY)
    assert report["decision"] == "WARN"
    assert report["warning_count"] == 1
    assert report["blocking_count"] == 0


def test_sarif_warning_level_maps_to_medium():
    report = evaluate_sarif(sarif_result("warning-rule", level="warning"), POLICY)
    assert report["decision"] == "WARN"
    assert report["findings"][0]["severity"] == "MEDIUM"


def test_low_numeric_score_is_informational():
    report = evaluate_sarif(sarif_result("low-rule", score=2.5), POLICY)
    assert report["decision"] == "PASS"
    assert report["findings"][0]["severity"] == "LOW"
    assert report["informational_count"] == 1


def test_unclassified_finding_fails_closed():
    report = evaluate_sarif(sarif_result("unknown-rule"), POLICY)
    assert report["decision"] == "BLOCK"
    assert report["unclassified_count"] == 1
    assert report["findings"][0]["blocking"] is True


def test_score_band_boundaries():
    bands = POLICY["score_bands"]
    assert score_to_severity(9.0, bands) == "CRITICAL"
    assert score_to_severity(7.0, bands) == "HIGH"
    assert score_to_severity(4.0, bands) == "MEDIUM"
    assert score_to_severity(3.9, bands) == "LOW"
    assert score_to_severity("not-a-score", bands) is None

from __future__ import annotations

from security_lab import api_fixed
from scripts.verify_api_remediation import EXPECTED_RULES, assess_remediation


class Request:
    def __init__(self, headers=None, args=None):
        self.headers = headers or {}
        self.args = args or {}


class Principal:
    user_id = 7
    api_key = "runtime-provided-test-key"


class FakeDatabase:
    def __init__(self):
        self.calls = []

    def execute(self, query, parameters):
        self.calls.append((query, parameters))
        return self

    def fetchall(self):
        return [{"id": 1, "name": "example"}]

    def fetchone(self):
        return {"id": 10, "owner_id": 7, "amount": 25}


def test_api_authentication_uses_supplied_runtime_key():
    request = Request(headers={"X-API-Key": "runtime-provided-test-key"})
    assert api_fixed.authenticate_request(request, "runtime-provided-test-key")
    assert not api_fixed.authenticate_request(request, "different-key")
    assert not api_fixed.authenticate_request(Request(), "runtime-provided-test-key")


def test_customer_search_uses_bound_sql_parameter():
    request = Request(
        headers={"X-API-Key": "runtime-provided-test-key"},
        args={"name": "' OR 1=1 --"},
    )
    db = FakeDatabase()

    result = api_fixed.search_customers(
        request, db, "runtime-provided-test-key"
    )

    query, parameters = db.calls[0]
    assert "?" in query
    assert "' OR 1=1 --" not in query
    assert parameters == ("%' OR 1=1 --%",)
    assert result == [{"id": 1, "name": "example"}]


def test_invoice_query_is_scoped_to_authenticated_owner():
    request = Request(headers={"X-API-Key": Principal.api_key})
    db = FakeDatabase()

    result = api_fixed.get_invoice(request, db, 10, Principal())

    query, parameters = db.calls[0]
    assert "owner_id = ?" in query
    assert parameters == (10, Principal.user_id)
    assert result["owner_id"] == Principal.user_id


def _sarif(rule_ids):
    rules = [
        {"id": rule_id, "defaultConfiguration": {"level": "error"}}
        for rule_id in rule_ids
    ]
    return {
        "version": "2.1.0",
        "runs": [{
            "tool": {"driver": {"name": "Semgrep", "rules": rules}},
            "results": [
                {
                    "ruleId": rule_id,
                    "level": "error",
                    "message": {"text": f"Detected {rule_id}"},
                }
                for rule_id in rule_ids
            ],
        }],
    }


def _policy():
    return {
        "policy_name": "Test policy",
        "policy_version": "1",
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
            rule_id: "HIGH" for rule_id in EXPECTED_RULES
        },
    }


def test_vulnerable_api_blocks_and_fixed_api_passes():
    assessment = assess_remediation(
        _sarif(sorted(EXPECTED_RULES)),
        _sarif([]),
        _policy(),
    )

    assert assessment["status"] == "PASS"
    assert assessment["before_gate"]["decision"] == "BLOCK"
    assert assessment["after_gate"]["decision"] == "PASS"
    assert assessment["detected_before"] == sorted(EXPECTED_RULES)
    assert assessment["detected_after"] == []


def test_remediation_fails_when_a_finding_remains_after_fix():
    remaining = ["api-sql-injection"]
    assessment = assess_remediation(
        _sarif(sorted(EXPECTED_RULES)),
        _sarif(remaining),
        _policy(),
    )

    assert assessment["status"] == "FAIL"
    assert assessment["still_present_after"] == remaining
    assert not assessment["checks"]["no_expected_vulnerabilities_detected_after_fix"]


def test_remediation_fails_when_a_vulnerability_is_missed_before_fix():
    detected = sorted(EXPECTED_RULES - {"api-broken-object-authorization"})
    assessment = assess_remediation(
        _sarif(detected),
        _sarif([]),
        _policy(),
    )

    assert assessment["status"] == "FAIL"
    assert assessment["missing_before"] == ["api-broken-object-authorization"]


def test_all_api_patterns_receive_high_policy_tier():
    assessment = assess_remediation(
        _sarif(sorted(EXPECTED_RULES)),
        _sarif([]),
        _policy(),
    )

    assert {item["severity"] for item in assessment["findings_before"]} == {"HIGH"}
    assert assessment["cvss_assigned"] is False



def test_semgrep_namespaced_rule_ids_are_normalized_for_policy_and_comparison():
    namespaced = ["semgrep." + rule_id for rule_id in sorted(EXPECTED_RULES)]
    assessment = assess_remediation(
        _sarif(namespaced),
        _sarif([]),
        _policy(),
    )

    assert assessment["status"] == "PASS"
    assert assessment["detected_before"] == sorted(EXPECTED_RULES)
    assert assessment["before_gate"]["decision"] == "BLOCK"
    assert {
        item["classification_source"]
        for item in assessment["before_gate"]["findings"]
    } == {"policy rule override"}

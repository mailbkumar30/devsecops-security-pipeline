from __future__ import annotations

import pytest

from scripts.verify_dast_report import collect_alerts, verify_report
from scripts.probe_dast_target import EXPECTED_BASE_URL, run_probes


def test_zap_report_requires_target_scoped_alert_and_expected_header_finding():
    report = {
        "site": [
            {
                "@host": "127.0.0.1",
                "@port": "8081",
                "alerts": [
                    {
                        "pluginId": "10021",
                        "alert": "X-Content-Type-Options Header Missing",
                        "riskdesc": "Low (Medium)",
                        "instances": [{"uri": "http://127.0.0.1:8081/health"}],
                    },
                    {
                        "pluginId": "40018",
                        "alert": "SQL Injection",
                        "riskdesc": "High",
                        "instances": [{"uri": "http://127.0.0.1:8081/api/users"}],
                    },
                ],
            }
        ]
    }
    result = verify_report(report)

    assert result["status"] == "PASS"
    assert result["alert_count"] == 2
    assert result["sql_injection_alert_detected_by_zap"] is True


def test_zap_report_fails_when_required_header_alert_is_missing():
    report = {
        "site": [{
            "@host": "127.0.0.1",
            "@port": "8081",
            "alerts": [{
                "pluginId": "40018",
                "alert": "SQL Injection",
                "riskdesc": "High",
                "instances": [{}],
            }],
        }]
    }

    result = verify_report(report)
    assert result["status"] == "FAIL"
    assert result["checks"]["zap_detected_sql_injection"]
    assert not result["checks"]["missing_x_content_type_options_alert_detected"]


def test_zap_report_rejects_unexpected_target_scope():
    report = {
        "site": [{
            "@host": "example.com",
            "@port": "443",
            "alerts": [{
                "pluginId": "10021",
                "alert": "X-Content-Type-Options Header Missing",
                "riskdesc": "Low",
                "instances": [{}],
            }],
        }]
    }
    result = verify_report(report)
    assert result["status"] == "FAIL"
    assert not result["checks"]["report_contains_only_expected_local_target"]


def test_report_alert_collection_handles_empty_site_list():
    assert collect_alerts({"site": []}) == []


def test_probe_url_is_hard_limited_to_local_training_api():
    with pytest.raises(ValueError, match="Safety guard"):
        run_probes("https://example.com")
    assert EXPECTED_BASE_URL == "http://127.0.0.1:8081"


def test_zap_report_fails_when_sql_injection_alert_is_missing():
    report = {
        "site": [{
            "@host": "127.0.0.1",
            "@port": "8081",
            "alerts": [{
                "pluginId": "10021",
                "alert": "X-Content-Type-Options Header Missing",
                "riskdesc": "Low",
                "instances": [{}],
            }],
        }]
    }
    result = verify_report(report)
    assert result["status"] == "FAIL"
    assert not result["checks"]["zap_detected_sql_injection"]

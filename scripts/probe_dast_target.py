"""Controlled runtime probes for the localhost-only DAST training API.

This script is intentionally hard-limited to 127.0.0.1:8081. It sends only
read-only requests to the synthetic in-memory training dataset.
"""

from __future__ import annotations

import argparse
import json
import sys
from urllib.error import HTTPError, URLError
from urllib.parse import urlencode
from urllib.request import urlopen


EXPECTED_BASE_URL = "http://127.0.0.1:8081"


def get_json(url: str) -> tuple[int, dict, dict[str, str]]:
    try:
        with urlopen(url, timeout=5) as response:
            body = response.read().decode("utf-8")
            return response.status, json.loads(body), dict(response.headers.items())
    except HTTPError as error:
        body = error.read().decode("utf-8", errors="replace")
        try:
            payload = json.loads(body)
        except json.JSONDecodeError:
            payload = {"raw": body}
        return error.code, payload, dict(error.headers.items())
    except URLError as error:
        raise RuntimeError(f"Unable to connect to local DAST target: {error}") from error


def run_probes(base_url: str) -> dict:
    if base_url.rstrip("/") != EXPECTED_BASE_URL:
        raise ValueError(
            f"Safety guard: probes are restricted to {EXPECTED_BASE_URL}; "
            "the target URL cannot be changed."
        )

    status, health, _ = get_json(base_url + "/health")
    if status != 200 or health.get("status") != "ok":
        raise RuntimeError("DAST target health check failed.")

    normal_url = base_url + "/api/users?" + urlencode({"name": "alice"})
    normal_status, normal, _ = get_json(normal_url)

    # A read-only boolean SQL injection payload against the local SQLite fixture.
    injection_url = base_url + "/api/users?" + urlencode({"name": "' OR 1=1 --"})
    injection_status, injected, _ = get_json(injection_url)

    normal_count = normal.get("count", 0)
    injected_count = injected.get("count", 0)
    sql_injection_confirmed = (
        normal_status == 200 and injection_status == 200
        and normal_count == 1 and injected_count > normal_count
    )

    invoice_status, invoice_payload, _ = get_json(base_url + "/api/invoices/1002")
    invoice = invoice_payload.get("invoice", {})
    unauthenticated_object_access = (
        invoice_status == 200 and invoice.get("id") == 1002
        and invoice.get("owner_id") == 2
    )

    _, _, headers = get_json(base_url + "/health")
    header_names = {name.lower() for name in headers}
    missing_security_header = "x-content-type-options" not in header_names

    checks = {
        "health_endpoint_reachable": True,
        "read_only_sql_injection_probe_confirms_unsafe_query": sql_injection_confirmed,
        "invoice_access_succeeds_without_authentication_or_owner_check": unauthenticated_object_access,
        "x_content_type_options_header_is_missing": missing_security_header,
    }
    return {
        "status": "PASS" if all(checks.values()) else "FAIL",
        "target": EXPECTED_BASE_URL,
        "checks": checks,
        "normal_search_result_count": normal_count,
        "injected_search_result_count": injected_count,
        "unauthenticated_invoice_owner_id": invoice.get("owner_id"),
        "note": "These probes use only read-only requests and synthetic in-memory data on localhost.",
    }


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--base-url", default=EXPECTED_BASE_URL)
    args = parser.parse_args()
    try:
        result = run_probes(args.base_url)
    except (RuntimeError, ValueError) as error:
        print(f"DAST probe error: {error}", file=sys.stderr)
        return 2

    for name, passed in result["checks"].items():
        print(f"{'PASS' if passed else 'FAIL'}: {name}")
    print(
        "DAST target probes: "
        f"{result['status']} | "
        f"normal_count={result['normal_search_result_count']} | "
        f"injected_count={result['injected_search_result_count']}"
    )
    return 0 if result["status"] == "PASS" else 1


if __name__ == "__main__":
    raise SystemExit(main())

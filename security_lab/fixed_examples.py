"""
Safer comparison examples for the Semgrep training lab.

These functions are examples of safer API choices. They are not called by the
main application and are not a universal substitute for context-specific review.
"""

import ast
import hashlib
import json
import subprocess
from typing import Any


def parse_literal(expression: str) -> Any:
    # Parses Python literals only; it does not evaluate arbitrary statements.
    return ast.literal_eval(expression)


def run_fixed_tool(user_argument: str) -> subprocess.CompletedProcess[str]:
    # Pass arguments as a list and avoid invoking a shell.
    return subprocess.run(
        ["/usr/bin/printf", "%s", user_argument],
        shell=False,
        check=True,
        capture_output=True,
        text=True,
    )


def deserialize_json_payload(payload: str) -> Any:
    # JSON parsing does not support arbitrary Python object constructors.
    return json.loads(payload)


def make_sha256_digest(value: str) -> str:
    return hashlib.sha256(value.encode("utf-8")).hexdigest()

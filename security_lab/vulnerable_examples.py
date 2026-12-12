"""
INTENTIONALLY VULNERABLE TRAINING FIXTURES.

Do not import or execute these functions. They are static-analysis specimens
for Semgrep validation only. The main application does not use this module.
"""

import hashlib
import pickle
import subprocess


def evaluate_user_expression(expression: str):
    # CWE-95: evaluates input as Python code.
    return eval(expression)  # Deliberately unsafe specimen: direct dynamic evaluation.


def run_user_command(command: str) -> None:
    # CWE-78: passes a complete string to a shell.
    subprocess.run(command, shell=True, check=False)


def deserialize_user_payload(payload: bytes):
    # CWE-502: pickle can execute attacker-controlled object construction.
    return pickle.loads(payload)


def make_legacy_digest(value: str) -> str:
    # CWE-327: MD5 is unsuitable where collision resistance is needed.
    return hashlib.md5(value.encode("utf-8")).hexdigest()

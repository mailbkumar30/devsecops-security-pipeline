# Semgrep SAST Lab

This folder contains two static-analysis fixtures:

- `vulnerable_examples.py`: intentionally unsafe code patterns that should be detected.
- `fixed_examples.py`: safer API choices that should not trigger the repository's custom rules.

**Safety boundary:** do not import or execute the vulnerable fixture. It exists only as source code for static scanning. The main application does not import it.

## Run the validation

From the repository root:

```bash
python -m pip install semgrep==1.189.0
python scripts/verify_semgrep_lab.py
```

The verifier expects Semgrep to detect four rule IDs in the vulnerable fixture and no corresponding findings in the fixed fixture.

## Rule mapping

| Rule ID | Risk | Safer direction |
|---|---|---|
| `python-dangerous-eval` | CWE-95: dynamic code evaluation | Parse literals with `ast.literal_eval` when that is the actual requirement |
| `python-shell-true` | CWE-78: OS command injection | Pass an argument list and avoid shell interpretation |
| `python-unsafe-pickle` | CWE-502: untrusted deserialization | Use a data-only format such as JSON where appropriate |
| `python-weak-md5` | CWE-327: risky cryptographic algorithm | Use a modern hash such as SHA-256 when a cryptographic hash is needed |

These rules are focused teaching examples, not a complete security policy. A finding requires investigation in its application context.

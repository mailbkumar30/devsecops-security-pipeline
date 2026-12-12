"""Safer API endpoint patterns for comparison with api_vulnerable.py.

These functions are illustrative building blocks, not a complete API server.
Authentication secrets are supplied by the runtime; database access is
parameterized; invoice retrieval is scoped to the authenticated principal.
"""

import hmac


def authenticate_request(request, expected_api_key):
    """Compare a supplied key with a runtime-provided secret safely."""
    supplied_key = request.headers.get("X-API-Key", "")
    if not supplied_key or not expected_api_key:
        return False
    return hmac.compare_digest(supplied_key, expected_api_key)


def search_customers(request, db, expected_api_key):
    """Use a bound parameter rather than interpolating input into SQL."""
    if not authenticate_request(request, expected_api_key):
        raise PermissionError("unauthorized")

    name = request.args.get("name", "")
    return db.execute(
        "SELECT id, name FROM customers WHERE name LIKE ?",
        (f"%{name}%",),
    ).fetchall()


def get_invoice(request, db, invoice_id, principal):
    """Enforce object ownership in the database query."""
    if not authenticate_request(request, principal.api_key):
        raise PermissionError("unauthorized")

    return db.execute(
        "SELECT id, owner_id, amount FROM invoices "
        "WHERE id = ? AND owner_id = ?",
        (invoice_id, principal.user_id),
    ).fetchone()

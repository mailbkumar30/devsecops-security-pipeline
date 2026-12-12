"""STATIC-ANALYSIS TRAINING FIXTURE — DO NOT IMPORT, RUN, OR DEPLOY.

These endpoint-shaped functions deliberately contain insecure patterns for
Semgrep detection. They use only an abstract request/database interface and
must remain isolated under security_lab/.
"""


def authenticate_request(request):
    """Broken authentication: compares a client key with a hardcoded value."""
    return request.headers.get("X-API-Key") == "training-only-key"


def search_customers(request, db):
    """SQL injection: untrusted query input is interpolated into SQL."""
    if not authenticate_request(request):
        raise PermissionError("unauthorized")

    name = request.args.get("name", "")
    return db.execute(
        f"SELECT id, name FROM customers WHERE name LIKE '%{name}%'"
    ).fetchall()


def get_invoice(request, db, invoice_id):
    """BOLA/IDOR: authenticated users can request any invoice identifier."""
    if not authenticate_request(request):
        raise PermissionError("unauthorized")

    # No owner/tenant constraint is applied to the requested object.
    return db.get_invoice(invoice_id)

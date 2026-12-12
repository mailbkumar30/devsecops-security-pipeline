"""Intentionally vulnerable local API used only by the DAST training lab.

Do not deploy this service or expose it beyond localhost. The API contains
deliberate SQL injection, missing object-level authorization, and absent
browser security headers so a controlled DAST scan has observable findings.
"""

from __future__ import annotations

import json
import sqlite3
from http.server import BaseHTTPRequestHandler, HTTPServer
from typing import Any
from urllib.parse import parse_qs, urlsplit


class DASTStore:
    """In-memory data store with an intentionally unsafe search query."""

    def __init__(self) -> None:
        self.connection = sqlite3.connect(":memory:", check_same_thread=False)
        self.connection.row_factory = sqlite3.Row
        self.connection.executescript(
            """
            CREATE TABLE users (id INTEGER PRIMARY KEY, username TEXT NOT NULL);
            INSERT INTO users (id, username) VALUES
                (1, 'alice'), (2, 'bob'), (3, 'charlie');

            CREATE TABLE invoices (
                id INTEGER PRIMARY KEY,
                owner_id INTEGER NOT NULL,
                amount REAL NOT NULL
            );
            INSERT INTO invoices (id, owner_id, amount) VALUES
                (1001, 1, 125.00), (1002, 2, 980.00);
            """
        )

    def search_users(self, name: str) -> list[dict[str, Any]]:
        # VULNERABLE: untrusted query text is interpolated into SQL.
        query = (
            "SELECT id, username FROM users "
            f"WHERE username LIKE '%{name}%'"
        )
        rows = self.connection.execute(query).fetchall()
        return [dict(row) for row in rows]

    def get_invoice(self, invoice_id: int) -> dict[str, Any] | None:
        # VULNERABLE: lookup is not scoped to an authenticated principal.
        row = self.connection.execute(
            "SELECT id, owner_id, amount FROM invoices WHERE id = ?",
            (invoice_id,),
        ).fetchone()
        return dict(row) if row else None


class DASTHandler(BaseHTTPRequestHandler):
    server_version = "DASTLab/0.1"

    def _send_json(self, status: int, payload: dict[str, Any]) -> None:
        body = json.dumps(payload).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        # Deliberately missing X-Content-Type-Options, X-Frame-Options,
        # Content-Security-Policy, and Cache-Control security headers.
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self) -> None:  # noqa: N802 - BaseHTTPRequestHandler contract
        parsed = urlsplit(self.path)

        if parsed.path == "/health":
            self._send_json(200, {"status": "ok", "service": "isolated-dast-lab"})
            return

        if parsed.path == "/api/users":
            name = parse_qs(parsed.query).get("name", [""])[0]
            try:
                users = self.server.store.search_users(name)  # type: ignore[attr-defined]
            except sqlite3.Error as error:
                # Deliberately exposes database error text for DAST observation.
                self._send_json(500, {"error": "database query failed", "detail": str(error)})
                return
            self._send_json(200, {"users": users, "count": len(users)})
            return

        if parsed.path.startswith("/api/invoices/"):
            raw_id = parsed.path.rsplit("/", 1)[-1]
            try:
                invoice_id = int(raw_id)
            except ValueError:
                self._send_json(400, {"error": "invalid invoice id"})
                return

            invoice = self.server.store.get_invoice(invoice_id)  # type: ignore[attr-defined]
            if invoice is None:
                self._send_json(404, {"error": "invoice not found"})
                return

            # No authentication or owner check: any caller can read any invoice.
            self._send_json(200, {"invoice": invoice})
            return

        self._send_json(404, {"error": "not found"})

    def log_message(self, fmt: str, *args: Any) -> None:
        print("DAST-LAB: " + (fmt % args))


class DASTHTTPServer(HTTPServer):
    def __init__(self, address: tuple[str, int]) -> None:
        super().__init__(address, DASTHandler)
        self.store = DASTStore()


def main() -> None:
    server = DASTHTTPServer(("127.0.0.1", 8081))
    print("Isolated DAST training API listening on http://127.0.0.1:8081")
    print("WARNING: intentionally vulnerable; local training use only")
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        server.server_close()


if __name__ == "__main__":
    main()

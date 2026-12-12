import json
import threading
import urllib.error
import urllib.request

from http.server import HTTPServer

from app.main import Handler


def test_health_endpoint_returns_ok():
    server = HTTPServer(("127.0.0.1", 0), Handler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        with urllib.request.urlopen(f"http://127.0.0.1:{server.server_port}/health") as response:
            assert response.status == 200
            assert json.loads(response.read()) == {
                "status": "ok",
                "service": "devsecops-demo",
            }
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=2)


def test_unknown_path_returns_404():
    server = HTTPServer(("127.0.0.1", 0), Handler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        try:
            urllib.request.urlopen(f"http://127.0.0.1:{server.server_port}/missing")
            raise AssertionError("Expected HTTP 404")
        except urllib.error.HTTPError as error:
            assert error.code == 404
            assert json.loads(error.read()) == {"error": "not_found"}
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=2)

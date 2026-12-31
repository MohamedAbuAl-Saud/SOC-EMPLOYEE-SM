# SOC-EMPLOYEE-SM
# © 2026 Mohamed Abu Al-Saud Izzat. All rights reserved. @A_Y_TR
import gzip
import json
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import pytest

from soc_employee_sm.app import create_app
from soc_employee_sm.config import Settings
from soc_employee_sm.notifier import FakeTransport
from soc_employee_sm.storage import Store
from conftest import ROOT


class Upstream(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def log_message(self, *args):
        pass

    def _body(self):
        length = int(self.headers.get("Content-Length") or 0)
        return self.rfile.read(length) if length else b""

    def _send(self, status, payload, headers=None):
        self.send_response(status)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Content-Length", str(len(payload)))
        for name, value in (headers or {}).items():
            self.send_header(name, value)
        self.end_headers()
        self.wfile.write(payload)

    def do_GET(self):
        if self.path.startswith("/slow"):
            time.sleep(1.2)
            self._send(200, b"late")
            return
        if self.path.startswith("/boom"):
            self._send(500, b"<html>server error</html>")
            return
        if self.path.startswith("/cookies"):
            self.send_response(200)
            self.send_header("Content-Type", "text/plain")
            self.send_header("Set-Cookie", "a=1; Path=/")
            self.send_header("Set-Cookie", "b=2; Path=/")
            self.send_header("Content-Length", "2")
            self.end_headers()
            self.wfile.write(b"ok")
            return
        if self.path.startswith("/gzip"):
            payload = gzip.compress(b"compressed-body")
            self._send(200, payload, {"Content-Encoding": "gzip"})
            return
        if self.path.startswith("/echo"):
            payload = json.dumps(
                {
                    "path": self.path,
                    "forwarded": self.headers.get("X-Forwarded-For", ""),
                    "real_ip": self.headers.get("X-Real-IP", ""),
                    "host": self.headers.get("Host", ""),
                    "agent": self.headers.get("User-Agent", ""),
                }
            ).encode()
            self._send(200, payload, {"Content-Type": "application/json"})
            return
        self._send(200, b"<html>hello from the site</html>")

    def do_POST(self):
        body = self._body()
        payload = json.dumps({"method": "POST", "path": self.path, "body": body.decode("utf-8", "replace")}).encode()
        self._send(200, payload, {"Content-Type": "application/json"})

    def do_HEAD(self):
        self._send(200, b"")


@pytest.fixture(scope="module")
def upstream():
    server = ThreadingHTTPServer(("127.0.0.1", 0), Upstream)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    yield "http://127.0.0.1:%d" % server.server_address[1]
    server.shutdown()
    server.server_close()


def build_app(tmp_path, upstream_url, **overrides):
    options = dict(
        database_path=str(tmp_path / "events.db"),
        rules_dir=str(ROOT / "rules"),
        dashboard_password="test-password",
        secret_key="test-secret",
        upstream_url=upstream_url,
        telegram_enabled=False,
        ai_enabled=False,
        geoip_enabled=False,
        digest_enabled=False,
        proxy_timeout=0.4,
    )
    options.update(overrides)
    settings = Settings(**options)
    store = Store(settings.database_path)
    transport = FakeTransport()
    app = create_app(settings, store=store, transport=transport)
    app.config["TESTING"] = True
    return app, store, transport


def test_pass_through_body(tmp_path, upstream):
    app, store, _ = build_app(tmp_path, upstream)
    client = app.test_client()
    response = client.get("/")
    assert response.status_code == 200
    assert b"hello from the site" in response.data


def test_pass_through_keeps_method_and_body(tmp_path, upstream):
    app, _, _ = build_app(tmp_path, upstream)
    response = app.test_client().post("/submit", json={"name": "mohamed"})
    payload = response.get_json()
    assert payload["method"] == "POST"
    assert "mohamed" in payload["body"]


def test_forwarded_headers_are_added(tmp_path, upstream):
    app, _, _ = build_app(tmp_path, upstream)
    response = app.test_client().get("/echo", headers={"X-Forwarded-For": "198.51.100.4"})
    payload = response.get_json()
    assert payload["forwarded"].startswith("198.51.100.4")
    assert payload["real_ip"] == "198.51.100.4"


def test_multiple_set_cookie_headers_survive(tmp_path, upstream):
    app, _, _ = build_app(tmp_path, upstream)
    response = app.test_client().get("/cookies")
    cookies = response.headers.getlist("Set-Cookie")
    assert len(cookies) == 2


def test_gzip_body_is_passed_through_untouched(tmp_path, upstream):
    app, _, _ = build_app(tmp_path, upstream)
    response = app.test_client().get("/gzip", headers={"Accept-Encoding": "gzip"})
    assert response.headers.get("Content-Encoding") == "gzip"
    assert gzip.decompress(response.data) == b"compressed-body"


def test_upstream_500_is_recorded_and_alerted(tmp_path, upstream):
    app, store, transport = build_app(tmp_path, upstream)
    response = app.test_client().get("/boom")
    assert response.status_code == 500
    rows, _ = store.search(hours=1, limit=10)
    assert [row["rule_id"] for row in rows] == ["upstream-5xx"]
    assert rows[0]["kind"] == "error"
    assert rows[0]["status_code"] == 500


def test_repeated_500s_group_into_one_incident(tmp_path, upstream):
    app, store, _ = build_app(tmp_path, upstream)
    client = app.test_client()
    for _ in range(3):
        client.get("/boom")
    incidents, total = store.incidents(state="open")
    assert total == 1
    assert incidents[0]["count"] == 3
    assert incidents[0]["rule_id"] == "upstream-5xx"


def test_upstream_timeout_returns_clean_page(tmp_path, upstream):
    app, store, _ = build_app(tmp_path, upstream, proxy_timeout=0.2)
    response = app.test_client().get("/slow")
    assert response.status_code == 504
    assert b"timed out" in response.data.lower()
    rows, _ = store.search(hours=1, limit=10)
    assert rows[0]["rule_id"] == "upstream-timeout"


def test_unreachable_upstream_returns_502(tmp_path):
    app, store, _ = build_app(tmp_path, "http://127.0.0.1:9")
    response = app.test_client().get("/")
    assert response.status_code == 502
    assert b"unreachable" in response.data.lower()
    rows, _ = store.search(hours=1, limit=10)
    assert rows[0]["rule_id"] == "upstream-unreachable"


def test_error_page_does_not_hang(tmp_path):
    app, _, _ = build_app(tmp_path, "http://127.0.0.1:9", proxy_timeout=0.2)
    started = time.time()
    response = app.test_client().get("/")
    assert response.status_code == 502
    assert time.time() - started < 3


def test_attack_request_is_logged_and_passed_in_alert_mode(tmp_path, upstream):
    app, store, _ = build_app(tmp_path, upstream)
    response = app.test_client().get("/search?q=1%20UNION%20SELECT%20pass%20FROM%20users")
    assert response.status_code == 200
    rows, _ = store.search(hours=1, limit=10)
    assert rows[0]["rule_id"] == "sqli-union-select"
    assert rows[0]["action"] == "logged"


def test_block_mode_blocks_high_severity(tmp_path, upstream):
    app, store, _ = build_app(tmp_path, upstream, mode="block")
    response = app.test_client().get("/search?q=1%20UNION%20SELECT%20pass%20FROM%20users")
    assert response.status_code == 403
    assert b"blocked" in response.data.lower()
    rows, _ = store.search(hours=1, limit=10)
    assert rows[0]["action"] == "blocked"


def test_block_mode_leaves_benign_traffic_alone(tmp_path, upstream):
    app, _, _ = build_app(tmp_path, upstream, mode="block")
    response = app.test_client().get("/search?q=O'Brien%20and%20sons")
    assert response.status_code == 200

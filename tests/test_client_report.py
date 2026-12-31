# SOC-EMPLOYEE-SM
# © 2026 Mohamed Abu Al-Saud Izzat. All rights reserved. @A_Y_TR
import pytest

from soc_employee_sm.app import create_app
from soc_employee_sm.config import Settings
from soc_employee_sm.notifier import FakeTransport
from soc_employee_sm.storage import Store
from conftest import ROOT


@pytest.fixture
def client(tmp_path):
    settings = Settings(
        database_path=str(tmp_path / "events.db"),
        rules_dir=str(ROOT / "rules"),
        dashboard_password="test-password",
        secret_key="test-secret",
        site_key="site-key-123",
        telegram_enabled=False,
        ai_enabled=False,
        geoip_enabled=False,
        digest_enabled=False,
        upstream_url="http://127.0.0.1:9",
    )
    store = Store(settings.database_path)
    app = create_app(settings, store=store, transport=FakeTransport())
    app.config["TESTING"] = True
    return app.test_client(), store


def test_valid_report_is_stored(client):
    http, store = client
    response = http.post("/_monitor/report", json={"site_key": "site-key-123", "message": "Uncaught TypeError", "source": "app.js", "url": "/checkout", "status": 0})
    assert response.status_code == 200
    rows, _ = store.search(hours=1, limit=10)
    assert rows[0]["rule_id"] == "client-error"
    assert "Uncaught TypeError" in rows[0]["snippet"]


def test_server_error_report_uses_5xx_rule(client):
    http, store = client
    http.post("/_monitor/report", json={"site_key": "site-key-123", "message": "fetch failed", "status": 502, "url": "/api/orders"})
    rows, _ = store.search(hours=1, limit=10)
    assert rows[0]["rule_id"] == "client-5xx"
    assert rows[0]["severity"] == "high"


def test_wrong_key_is_rejected(client):
    http, store = client
    response = http.post("/_monitor/report", json={"site_key": "wrong", "message": "x"})
    assert response.status_code == 403
    rows, _ = store.search(hours=1, limit=10)
    assert rows == []


def test_reports_are_rate_limited(client):
    http, store = client
    for _ in range(70):
        http.post("/_monitor/report", json={"site_key": "site-key-123", "message": "spam", "url": "/x"})
    rows, total = store.search(hours=1, limit=500)
    assert total <= 61


def test_reporting_disabled_without_site_key(tmp_path):
    settings = Settings(
        database_path=str(tmp_path / "events.db"),
        rules_dir=str(ROOT / "rules"),
        secret_key="x",
        site_key="",
        ai_enabled=False,
        geoip_enabled=False,
        digest_enabled=False,
    )
    app = create_app(settings, store=Store(settings.database_path), transport=FakeTransport())
    response = app.test_client().post("/_monitor/report", json={"message": "x"})
    assert response.status_code == 404

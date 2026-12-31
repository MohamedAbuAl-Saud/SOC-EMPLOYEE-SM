# SOC-EMPLOYEE-SM
# © 2026 Mohamed Abu Al-Saud Izzat. All rights reserved. @A_Y_TR
import re

import pytest

from soc_employee_sm.app import create_app
from soc_employee_sm.config import Settings
from soc_employee_sm.notifier import FakeTransport
from soc_employee_sm.storage import Store
from conftest import ROOT


def build(tmp_path):
    settings = Settings(
        database_path=str(tmp_path / "events.db"),
        rules_dir=str(ROOT / "rules"),
        dashboard_username="owner",
        dashboard_password="owner-password",
        secret_key="test-secret",
        telegram_enabled=False,
        ai_enabled=False,
        geoip_enabled=False,
        digest_enabled=False,
        upstream_url="http://127.0.0.1:9",
    )
    store = Store(settings.database_path)
    app = create_app(settings, store=store, transport=FakeTransport(), env_path=str(tmp_path / ".env"))
    app.config["TESTING"] = True
    return app, store


def login(client, username, password):
    return client.post("/_monitor/login", data={"username": username, "password": password}, follow_redirects=True)


def test_bootstrap_owner_can_sign_in(tmp_path):
    app, store = build(tmp_path)
    client = app.test_client()
    response = login(client, "owner", "owner-password")
    assert response.status_code == 200
    assert b"Open incidents" in response.data


def test_login_attempts_are_audited(tmp_path):
    app, store = build(tmp_path)
    client = app.test_client()
    login(client, "owner", "wrong")
    login(client, "owner", "owner-password")
    entries = store.audit_entries(limit=10)
    actions = [entry["action"] for entry in entries]
    assert "login.failure" in actions
    assert "login.success" in actions
    failure = [entry for entry in entries if entry["action"] == "login.failure"][0]
    assert failure["actor"] == "owner"
    assert failure["detail"]


def test_analyst_cannot_open_admin(tmp_path):
    app, store = build(tmp_path)
    client = app.test_client()
    login(client, "owner", "owner-password")
    client.post("/_monitor/admin/accounts", data={"action": "create", "username": "sara", "password": "sara-password", "role": "analyst"})
    reader = app.test_client()
    login(reader, "sara", "sara-password")
    assert reader.get("/_monitor/").status_code == 200
    assert reader.get("/_monitor/admin/status").status_code == 403
    assert reader.get("/_monitor/admin/rules").status_code == 403
    assert reader.get("/_monitor/admin/audit").status_code == 403


def test_analyst_cannot_change_incident_state(tmp_path):
    app, store = build(tmp_path)
    owner = app.test_client()
    login(owner, "owner", "owner-password")
    owner.post("/_monitor/admin/accounts", data={"action": "create", "username": "sara", "password": "sara-password", "role": "analyst"})
    reader = app.test_client()
    login(reader, "sara", "sara-password")
    page = reader.get("/_monitor/").data
    assert b"read-only" not in page or b"Handled" not in page
    token = _csrf(reader)
    response = reader.post("/_monitor/incident/1/state", data={"state": "handled", "csrf": token})
    assert response.status_code == 403


def test_rule_toggle_stops_detection_without_restart(tmp_path):
    app, store = build(tmp_path)
    client = app.test_client()
    login(client, "owner", "owner-password")
    def sqli_events():
        rows, _ = store.search(hours=1, limit=50, rule_id="sqli-union-select")
        return len(rows)

    client.get("/search?q=1%20UNION%20SELECT%20pass%20FROM%20users")
    assert sqli_events() == 1
    client.post("/_monitor/admin/rules", data={"rule_id": "sqli-union-select", "enabled": "0"})
    client.get("/search?q=1%20UNION%20SELECT%20pass%20FROM%20users")
    assert sqli_events() == 1
    assert "sqli-union-select" in store.disabled_rules()
    client.post("/_monitor/admin/rules", data={"rule_id": "sqli-union-select", "enabled": "1"})
    client.get("/search?q=1%20UNION%20SELECT%20pass%20FROM%20users")
    assert sqli_events() == 2


def test_rule_toggle_is_audited(tmp_path):
    app, store = build(tmp_path)
    client = app.test_client()
    login(client, "owner", "owner-password")
    client.post("/_monitor/admin/rules", data={"rule_id": "xss-script-tag", "enabled": "0"})
    entries = store.audit_entries(limit=20)
    assert any(entry["action"] == "rule.toggle" and entry["target"] == "xss-script-tag" for entry in entries)


def test_settings_change_applies_immediately(tmp_path):
    app, store = build(tmp_path)
    client = app.test_client()
    login(client, "owner", "owner-password")
    response = client.post(
        "/_monitor/admin/settings",
        data={
            "mode": "alert",
            "alert_min_severity": "critical",
            "rule_cooldown_seconds": "5",
            "incident_window_minutes": "10",
            "brute_force_threshold": "3",
            "flood_threshold": "50",
            "notfound_threshold": "10",
            "digest_time": "07:30",
            "digest_enabled": "1",
        },
        follow_redirects=True,
    )
    assert response.status_code == 200
    context = app.extensions["soc_employee_sm"]
    assert context.settings.alert_min_severity == "critical"
    assert context.settings.brute_force_threshold == 3
    assert context.throttle.cooldown_seconds == 5
    assert context.guard.brute_force.threshold == 3
    assert any(entry["action"] == "settings.update" for entry in store.audit_entries(limit=20))


def test_invalid_setting_is_rejected(tmp_path):
    app, store = build(tmp_path)
    client = app.test_client()
    login(client, "owner", "owner-password")
    response = client.post("/_monitor/admin/settings", data={"mode": "banana", "alert_min_severity": "high", "rule_cooldown_seconds": "1", "incident_window_minutes": "30", "brute_force_threshold": "8", "flood_threshold": "120", "notfound_threshold": "25", "digest_time": "08:00"})
    assert b"must be alert or block" in response.data
    assert app.extensions["soc_employee_sm"].settings.mode == "alert"


def test_account_password_change_and_disable(tmp_path):
    app, store = build(tmp_path)
    client = app.test_client()
    login(client, "owner", "owner-password")
    client.post("/_monitor/admin/accounts", data={"action": "create", "username": "omar", "password": "omar-password", "role": "analyst"})
    client.post("/_monitor/admin/accounts", data={"action": "password", "username": "omar", "password": "new-omar-pass"})
    fresh = app.test_client()
    assert login(fresh, "omar", "new-omar-pass").status_code == 200
    client.post("/_monitor/admin/accounts", data={"action": "toggle", "username": "omar", "active": "0"})
    blocked = app.test_client()
    response = blocked.post("/_monitor/login", data={"username": "omar", "password": "new-omar-pass"})
    assert b"Wrong password" in response.data


def test_status_page_shows_dependencies(tmp_path):
    app, store = build(tmp_path)
    client = app.test_client()
    login(client, "owner", "owner-password")
    response = client.get("/_monitor/admin/status")
    assert response.status_code == 200
    assert b"Telegram" in response.data
    assert b"Gemini" in response.data


def _csrf(client):
    with client.session_transaction() as session:
        return session.get("csrf", "")


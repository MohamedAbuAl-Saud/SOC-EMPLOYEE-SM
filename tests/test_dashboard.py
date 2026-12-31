# SOC-EMPLOYEE-SM
# © 2026 Mohamed Abu Al-Saud Izzat. All rights reserved. @A_Y_TR
import pytest

from soc_employee_sm.app import create_app
from soc_employee_sm.config import Settings
from soc_employee_sm.notifier import FakeTransport
from soc_employee_sm.storage import Store
from conftest import ROOT


@pytest.fixture
def app(tmp_path):
    settings = Settings(
        database_path=str(tmp_path / "events.db"),
        rules_dir=str(ROOT / "rules"),
        dashboard_password="test-password",
        secret_key="test-secret",
        telegram_enabled=False,
        ai_enabled=False,
        geoip_enabled=False,
        digest_enabled=False,
        upstream_url="http://127.0.0.1:9",
    )
    store = Store(settings.database_path)
    application = create_app(settings, store=store, transport=FakeTransport())
    application.config["TESTING"] = True
    return application, store


def test_dashboard_requires_login(app):
    application, _ = app
    response = application.test_client().get("/_monitor/")
    assert response.status_code == 302
    assert "/_monitor/login" in response.headers["Location"]


def test_login_with_wrong_password(app):
    application, _ = app
    response = application.test_client().post("/_monitor/login", data={"password": "nope"})
    assert b"Wrong password" in response.data


def test_login_and_view_dashboard(app):
    application, _ = app
    client = application.test_client()
    response = client.post("/_monitor/login", data={"password": "test-password"}, follow_redirects=True)
    assert response.status_code == 200
    assert b"Open incidents" in response.data
    assert b"Event log" in response.data


def test_health_endpoint_is_public(app):
    application, _ = app
    response = application.test_client().get("/_monitor/health")
    assert response.status_code == 200
    assert response.get_json()["status"] in ("up", "down")


def test_static_css_is_served(app):
    application, _ = app
    response = application.test_client().get("/_monitor/static/app.css")
    assert response.status_code == 200
    assert b"--accent" in response.data


def test_incident_state_change_needs_csrf(app):
    application, store = app
    client = application.test_client()
    client.post("/_monitor/login", data={"password": "test-password"})
    response = client.post("/_monitor/incident/1/state", data={"state": "handled", "csrf": "wrong"})
    assert response.status_code == 400


def test_incident_page_renders_timeline(app):
    from dataclasses import replace

    from soc_employee_sm.detector import Match
    from soc_employee_sm.events import attack_event
    from conftest import build_parts

    application, store = app
    parts = build_parts(path="/search", query="q=1 UNION SELECT 1")
    match = Match("sqli-union-select", "UNION SELECT in a parameter", "sqli", "high", "query", "q=1 UNION SELECT 1")
    event = attack_event(match, parts, "logged")
    stored = replace(event, id=store.add(event))
    incident_id, _ = store.attach_incident(stored, 30)
    store.set_incident(stored.id, incident_id)
    client = application.test_client()
    client.post("/_monitor/login", data={"password": "test-password"})
    response = client.get("/_monitor/incident/%d" % incident_id)
    assert response.status_code == 200
    assert b"Timeline" in response.data
    assert b"sqli-union-select" in response.data

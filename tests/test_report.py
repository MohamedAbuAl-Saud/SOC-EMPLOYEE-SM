# SOC-EMPLOYEE-SM
# © 2026 Mohamed Abu Al-Saud Izzat. All rights reserved. @A_Y_TR
import pytest

from soc_employee_sm import report
from soc_employee_sm.analysts import run_pipeline
from soc_employee_sm.app import create_app
from soc_employee_sm.config import Settings
from soc_employee_sm.detector import Match
from soc_employee_sm.events import attack_event
from soc_employee_sm.notifier import FakeTransport
from soc_employee_sm.storage import Store
from conftest import ROOT, build_parts


def seed(store):
    parts = build_parts(path="/search", query="q=1 UNION SELECT pass FROM users", ip="8.8.8.8")
    match = Match("sqli-union-select", "UNION SELECT in a parameter", "sqli", "high", "query", "q=1 UNION SELECT pass FROM users")
    event = attack_event(match, parts, "logged", status_code=200)
    event_id = store.add(event)
    incident_id, _ = store.attach_incident(event, 30)
    store.set_incident(event_id, incident_id)
    store.set_escalation(incident_id, True, "a clear attack class at high severity")
    return incident_id


def test_pdf_is_generated(tmp_path):
    store = Store(tmp_path / "events.db")
    incident_id = seed(store)
    incident = store.incident(incident_id)
    events = store.incident_events(incident_id)
    payload = report.build(incident, events, [], "An SQL injection attempt.")
    assert payload.startswith(b"%PDF")
    assert payload.rstrip().endswith(b"%%EOF")
    assert len(payload) > 4000


def test_pdf_contains_pages_and_credit(tmp_path):
    store = Store(tmp_path / "events.db")
    incident_id = seed(store)
    payload = report.build(store.incident(incident_id), store.incident_events(incident_id), [], "")
    assert b"/Type /Page" in payload
    assert b"SOC-EMPLOYEE-SM" in payload


def test_pdf_with_team_findings(tmp_path):
    store = Store(tmp_path / "events.db")
    incident_id = seed(store)
    context = type("Context", (), {"store": store, "settings": Settings(), "resolver": None, "notifier": None, "analysts": None})()
    findings = run_pipeline(context, incident_id)
    assert [stage for stage, _verdict, _score, _detail in findings] == ["triage", "investigation", "intel", "reporting"]
    payload = report.build(store.incident(incident_id), store.incident_events(incident_id), store.findings(incident_id), "")
    assert len(payload) > 5000


def test_investigation_is_substantive(tmp_path):
    store = Store(tmp_path / "events.db")
    incident_id = seed(store)
    context = type("Context", (), {"store": store, "settings": Settings()})()
    findings = run_pipeline(context, incident_id)
    detail = [item for item in findings if item[0] == "investigation"][0][3]
    for expected in ("Attack class", "Objective", "What success would have given", "Supporting evidence", "Next step"):
        assert expected in detail
    assert len(detail) > 250


def test_report_endpoint_serves_pdf(tmp_path):
    settings = Settings(
        database_path=str(tmp_path / "events.db"),
        rules_dir=str(ROOT / "rules"),
        dashboard_username="owner",
        dashboard_password="owner-password",
        secret_key="x",
        telegram_enabled=False,
        ai_enabled=False,
        geoip_enabled=False,
        digest_enabled=False,
        upstream_url="http://127.0.0.1:9",
    )
    store = Store(settings.database_path)
    incident_id = seed(store)
    app = create_app(settings, store=store, transport=FakeTransport())
    app.config["TESTING"] = True
    client = app.test_client()
    client.post("/_monitor/login", data={"username": "owner", "password": "owner-password"})
    response = client.get("/_monitor/incident/%d/report.pdf" % incident_id)
    assert response.status_code == 200
    assert response.mimetype == "application/pdf"
    assert response.data.startswith(b"%PDF")
    assert any(entry["action"] == "incident.export" for entry in store.audit_entries(limit=20))


def test_report_requires_login(tmp_path):
    settings = Settings(
        database_path=str(tmp_path / "events.db"),
        rules_dir=str(ROOT / "rules"),
        dashboard_password="owner-password",
        secret_key="x",
        ai_enabled=False,
        geoip_enabled=False,
        digest_enabled=False,
        upstream_url="http://127.0.0.1:9",
    )
    app = create_app(settings, store=Store(settings.database_path), transport=FakeTransport())
    response = app.test_client().get("/_monitor/incident/1/report.pdf")
    assert response.status_code == 302

# SOC-EMPLOYEE-SM
# © 2026 Mohamed Abu Al-Saud Izzat. All rights reserved. @A_Y_TR
import pytest

from soc_employee_sm.app import create_app
from soc_employee_sm.config import Settings
from soc_employee_sm.detector import Match
from soc_employee_sm.events import attack_event
from soc_employee_sm.notifier import FakeTransport
from soc_employee_sm.payload import RequestParts
from soc_employee_sm.pipeline import record
from soc_employee_sm.storage import Store
from conftest import ROOT

PUBLIC = "45.83.12.9"
AGENT = "sqlmap/1.8 (https://sqlmap.org)"


def request_parts(query="id=1' UNION SELECT username, password FROM accounts--", ip=PUBLIC, path="/product"):
    return RequestParts(
        method="GET",
        path=path,
        query=query,
        body="",
        cookie="session=abc123",
        user_agent=AGENT,
        header="Host: site.example\nUser-Agent: sqlmap/1.8\nAccept: */*",
        content_length=0,
        client_ip=ip,
    )


@pytest.fixture
def app(tmp_path):
    settings = Settings(
        database_path=str(tmp_path / "events.db"),
        rules_dir=str(ROOT / "rules"),
        dashboard_password="test-password",
        secret_key="test-secret",
        ai_enabled=False,
        geoip_enabled=False,
        digest_enabled=False,
        upstream_url="http://127.0.0.1:9",
    )
    store = Store(settings.database_path)
    application = create_app(settings, store=store, transport=FakeTransport())
    application.config["TESTING"] = True
    return application, store


def make_incident(application, ip=PUBLIC):
    context = application.extensions["soc_employee_sm"]
    match = Match("sqli-union", "SQL injection with UNION SELECT", "sqli", "critical", "query", "UNION SELECT username, password")
    with application.app_context():
        record(context, attack_event(match, request_parts(ip=ip), "logged"))
    return context.store.incidents(state="all")[0][0]



def signed_in(application):
    client = application.test_client()
    client.post("/_monitor/login", data={"username": "owner", "password": "test-password"})
    return client


def test_the_event_keeps_the_request_as_received(app):
    application, store = app
    make_incident(application)
    event = store.search(hours=24)[0][0]
    assert event["url"].startswith("/product?id=1")
    assert "User-Agent: sqlmap/1.8" in event["headers"]
    assert event["user_agent"] == AGENT


def test_the_incident_page_shows_every_section(app):
    application, store = app
    incident = make_incident(application)
    page = signed_in(application).get("/_monitor/incident/%d" % incident["id"])
    assert page.status_code == 200
    body = page.data
    assert b"The request as received" in body
    assert b"UNION SELECT username, password FROM accounts" in body
    assert b"User-Agent: sqlmap/1.8" in body
    assert b"Detection" in body
    assert b"SQL injection with UNION SELECT" in body
    assert b"Related activity from this source" in body
    assert b"Action taken" in body
    assert b"Copy the raw request" in body
    assert b"sqlmap/1.8 (https://sqlmap.org)" in body


def test_related_activity_groups_events_from_the_same_source(app):
    application, store = app
    context = application.extensions["soc_employee_sm"]
    incident = make_incident(application)
    other = Match("probe-env", "Probe for a dotfile", "probe", "medium", "path", "/.env")
    with application.app_context():
        record(context, attack_event(other, request_parts(query="", path="/.env"), "logged"))
    page = signed_in(application).get("/_monitor/incident/%d" % incident["id"])
    assert b"Probe for a dotfile" in page.data
    assert b"2 events in 7 days" in page.data


def test_the_action_section_shows_a_block_and_its_expiry(app):
    application, store = app
    incident = make_incident(application)
    store.add_block(PUBLIC, "console request matched rule sqli-union", "console-guard", 2880)
    page = signed_in(application).get("/_monitor/incident/%d" % incident["id"])
    assert b"blocked until" in page.data
    assert b"console request matched rule sqli-union" in page.data


def test_the_incident_page_is_readable_without_headers(app):
    application, store = app
    context = application.extensions["soc_employee_sm"]
    match = Match("scanner-user-agent", "Scanner user agent", "scanner", "medium", "user_agent", "sqlmap")
    with application.app_context():
        record(context, attack_event(match, request_parts(query=""), "logged"))
    incident = store.incidents(state="all")[0][0]
    page = signed_in(application).get("/_monitor/incident/%d" % incident["id"])
    assert page.status_code == 200
    assert b"no headers were captured" not in page.data


def test_the_pdf_takes_the_block_and_related_counts(app):
    from soc_employee_sm import report

    if not report.available():
        pytest.skip("reportlab is not installed")
    incident = make_incident(app[0])
    store = app[1]
    payload = report.build(
        store.incident(incident["id"]),
        store.incident_events(incident["id"]),
        store.findings(incident["id"]),
        "",
        address_block={"expires_at": "2027-01-02 00:00:00", "reason": "test"},
        related={"total": 3, "rules": 2},
    )
    assert payload.startswith(b"%PDF")
    assert len(payload) > 4000

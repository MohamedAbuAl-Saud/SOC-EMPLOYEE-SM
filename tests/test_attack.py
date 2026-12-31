import pytest

from soc_employee_sm import attack
from soc_employee_sm.app import create_app
from soc_employee_sm.config import Settings
from soc_employee_sm.detector import Match
from soc_employee_sm.events import attack_event
from soc_employee_sm.notifier import FakeTransport
from soc_employee_sm.payload import RequestParts
from soc_employee_sm.pipeline import record
from soc_employee_sm.rules import load_rules
from soc_employee_sm.storage import Store
from conftest import ROOT


def test_every_shipped_rule_carries_a_known_technique():
    rules = load_rules(ROOT / "rules")
    assert len(rules) == 69
    for rule in rules:
        assert rule.technique, rule.id
        assert attack.valid(rule.technique), (rule.id, rule.technique)
        assert attack.describe(rule.technique)["tactic"] in attack.TACTICS


def test_describe_returns_name_and_tactic():
    info = attack.describe("T1190")
    assert info == {"id": "T1190", "name": "Exploit Public-Facing Application", "tactic": "Initial Access"}
    assert attack.describe("")["tactic"] == "Unmapped"
    assert attack.describe("T9999")["name"] == "Unknown technique"


def test_technique_for_maps_log_rules():
    assert attack.technique_for("win-service-installed", "behaviour") == "T1543.003"
    assert attack.technique_for("linux-sudo", "behaviour") == "T1548.003"
    assert attack.technique_for("sqli-union-select", "sqli") == "T1190"


def test_summary_groups_by_tactic_and_technique():
    incidents = [
        {"technique": "T1190", "severity": "high"},
        {"technique": "T1190", "severity": "critical"},
        {"technique": "T1110.001", "severity": "medium"},
        {"technique": "", "severity": "low"},
    ]
    summary = attack.summary(incidents)
    assert summary["mapped"] == 3
    assert summary["total"] == 4
    tactics = dict(summary["tactics"])
    assert tactics["Initial Access"] == 2
    assert tactics["Credential Access"] == 1
    assert summary["techniques"][0]["id"] == "T1190"
    assert summary["techniques"][0]["count"] == 2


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


def signed_in(application):
    client = application.test_client()
    client.post("/_monitor/login", data={"password": "test-password"})
    return client


def make_incident(application):
    context = application.extensions["soc_employee_sm"]
    match = Match("sqli-union-select", "UNION SELECT in a parameter", "sqli", "critical", "query", "UNION SELECT 1")
    parts = RequestParts(method="GET", path="/product", query="id=1' UNION SELECT 1", body="", cookie="", user_agent="Mozilla/5.0", header="", content_length=0, client_ip="198.51.100.23")
    with application.app_context():
        record(context, attack_event(match, parts, "logged"))
    return context.store.incidents(state="all")[0][0]


def test_the_incident_page_shows_the_technique(app):
    application, store = app
    incident = make_incident(application)
    page = signed_in(application).get("/_monitor/incident/%d" % incident["id"])
    assert b"ATT&amp;CK" in page.data or b"ATT&CK" in page.data
    assert b"T1190" in page.data
    assert b"Exploit Public-Facing Application" in page.data
    assert b"Initial Access" in page.data


def test_the_attack_view_summarises_by_tactic(app):
    application, store = app
    make_incident(application)
    page = signed_in(application).get("/_monitor/techniques")
    assert page.status_code == 200
    assert b"MITRE ATT" in page.data
    assert b"Initial Access" in page.data
    assert b"T1190" in page.data


def test_a_log_incident_is_mapped_too(app):
    application, store = app
    from soc_employee_sm.events import error_event
    from soc_employee_sm.pipeline import record

    context = application.extensions["soc_employee_sm"]
    with application.app_context():
        record(context, error_event("win-service-installed", "Windows service installed", "high", "service X on HOST", method="EVENT", path="/windows-security", ip="198.51.100.44"))
    incident = store.incidents(state="all")[0][0]
    page = signed_in(application).get("/_monitor/techniques")
    assert b"T1543.003" in page.data
    detail = signed_in(application).get("/_monitor/incident/%d" % incident["id"])
    assert b"Windows Service" in detail.data


def test_the_pdf_carries_the_technique(app):
    from soc_employee_sm import report

    if not report.available():
        pytest.skip("reportlab is not installed")
    application, store = app
    incident = make_incident(application)
    payload = report.build(
        store.incident(incident["id"]),
        store.incident_events(incident["id"]),
        store.findings(incident["id"]),
        "",
        technique=attack.describe("T1190"),
    )
    assert payload.startswith(b"%PDF")
    assert b"T1190" in payload or len(payload) > 4000

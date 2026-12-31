# SOC-EMPLOYEE-SM
# © 2026 Mohamed Abu Al-Saud Izzat. All rights reserved. @A_Y_TR
import pytest

from soc_employee_sm.alertpolicy import CATEGORY_KEY, SEVERITY_KEY, AlertPolicy
from soc_employee_sm.app import create_app
from soc_employee_sm.config import Settings
from soc_employee_sm.detector import Match
from soc_employee_sm.events import attack_event
from soc_employee_sm.notifier import FakeTransport, Notifier
from soc_employee_sm.payload import RequestParts
from soc_employee_sm.pipeline import record
from soc_employee_sm.storage import Store
from soc_employee_sm.throttle import AlertThrottle
from conftest import BROWSER, ROOT

PUBLIC = "45.83.12.9"


def parts(path="/", query="", ip=PUBLIC):
    return RequestParts(
        method="GET",
        path=path,
        query=query,
        body="",
        cookie="",
        user_agent=BROWSER,
        header="",
        content_length=0,
        client_ip=ip,
    )


def match(rule_id="sqli-union", category="sqli", severity="high"):
    return Match(rule_id, "SQL injection in a parameter", category, severity, "query", "' UNION SELECT 1--")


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
        telegram_enabled=False,
        upstream_url="http://127.0.0.1:9",
    )
    store = Store(settings.database_path)
    transport = FakeTransport()
    application = create_app(settings, store=store, transport=transport)
    application.config["TESTING"] = True
    return application, store, transport



def signed_in(application, password="test-password"):
    client = application.test_client()
    client.post("/_monitor/login", data={"username": "owner", "password": password})
    return client


def test_defaults_turn_every_type_on_and_low_severity_off(tmp_path):
    store = Store(str(tmp_path / "events.db"))
    policy = AlertPolicy(store, Settings(alert_min_severity="medium")).refresh()
    categories = policy.categories()
    severities = policy.severities()
    assert all(categories.values())
    assert "sqli" in categories and "scanner" in categories
    assert severities == {"low": False, "medium": True, "high": True, "critical": True}


def test_muting_a_category_stops_the_telegram_alert(tmp_path):
    store = Store(str(tmp_path / "events.db"))
    policy = AlertPolicy(store, Settings()).refresh()
    transport = FakeTransport()
    notifier = Notifier(transport, AlertThrottle(0), True, "medium", policy=policy)
    notifier.start()
    event = attack_event(match(), parts(query="x' UNION SELECT 1--"), "logged")
    assert notifier.submit(event) is True
    assert notifier.flush(2) is True
    assert len(transport.messages) == 1
    policy.update([name for name in policy.categories() if name != "sqli"], ["medium", "high", "critical"], "owner")
    assert notifier.submit(attack_event(match(), parts(query="y' UNION SELECT 2--"), "logged")) is False
    assert notifier.flush(2) is True
    assert len(transport.messages) == 1
    notifier.stop()


def test_muting_a_severity_stops_the_alert(tmp_path):
    store = Store(str(tmp_path / "events.db"))
    policy = AlertPolicy(store, Settings()).refresh()
    transport = FakeTransport()
    notifier = Notifier(transport, AlertThrottle(0), True, "low", policy=policy)
    policy.update(list(policy.categories()), ["critical"], "owner")
    assert notifier.submit(attack_event(match(severity="medium"), parts(), "logged")) is False
    assert notifier.submit(attack_event(match(severity="critical"), parts(), "logged")) is True


def test_the_switches_are_stored_and_read_back(tmp_path):
    store = Store(str(tmp_path / "events.db"))
    policy = AlertPolicy(store, Settings()).refresh()
    policy.update(["scanner", "probe"], ["critical"], "owner")
    stored = store.settings_overrides()
    assert stored[CATEGORY_KEY] == "scanner,probe"
    assert stored[SEVERITY_KEY] == "critical"
    fresh = AlertPolicy(store, Settings()).refresh()
    assert fresh.categories()["scanner"] is True
    assert fresh.categories()["sqli"] is False
    assert fresh.severities()["high"] is False


def test_a_muted_incident_leaves_the_inbox_but_stays_in_the_database(app):
    application, store, _ = app
    context = application.extensions["soc_employee_sm"]
    with application.app_context():
        record(context, attack_event(match(), parts(query="x' UNION SELECT 1--"), "logged"))
    incidents, total = store.incidents(state="all")
    assert total == 1
    title = incidents[0]["title"]
    client = signed_in(application)
    before = client.get("/_monitor/incidents?state=all")
    assert title.encode() in before.data
    client.post("/_monitor/admin/alerts", data={"severity": ["high", "critical"], "category": ["probe"]}, follow_redirects=True)
    after = client.get("/_monitor/incidents?state=all")
    assert title.encode() not in after.data
    assert b"hidden because their alert type is muted" in after.data
    shown = client.get("/_monitor/incidents?state=all&all=1")
    assert title.encode() in shown.data
    assert store.incidents(state="all")[1] == 1


def test_the_alert_screen_saves_and_audits(app):
    application, store, _ = app
    client = signed_in(application)
    page = client.get("/_monitor/admin/alerts")
    assert page.status_code == 200
    assert b"Alert switches" in page.data
    assert b"External scanning tools" in page.data
    client.post(
        "/_monitor/admin/alerts",
        data={"category": ["sqli", "xss"], "severity": ["high", "critical"]},
        follow_redirects=True,
    )
    policy = application.extensions["soc_employee_sm"].policy
    assert policy.categories()["sqli"] is True
    assert policy.categories()["scanner"] is False
    assert policy.severities()["medium"] is False
    assert "alerts.policy" in [row["action"] for row in store.audit_entries(limit=10)]


def test_an_analyst_cannot_change_the_switches(app):
    application, store, _ = app
    store.create_account("watcher", __import__("soc_employee_sm.accounts", fromlist=["hash_password"]).hash_password("watch-password"), "analyst")
    client = application.test_client()
    client.post("/_monitor/login", data={"username": "watcher", "password": "watch-password"})
    assert client.get("/_monitor/admin/alerts").status_code == 403
    assert client.post("/_monitor/admin/alerts", data={"category": ["sqli"]}).status_code == 403


def test_the_owner_deletes_one_event_and_it_is_audited(app):
    application, store, _ = app
    context = application.extensions["soc_employee_sm"]
    with application.app_context():
        stored = record(context, attack_event(match(), parts(), "logged"))
    client = signed_in(application)
    client.post("/_monitor/admin/delete", data={"what": "event", "id": str(stored.id), "confirm": "nope"})
    assert store.search(hours=24)[1] == 1
    client.post("/_monitor/admin/delete", data={"what": "event", "id": str(stored.id), "confirm": "DELETE"})
    assert store.search(hours=24)[1] == 0
    assert "event.delete" in [row["action"] for row in store.audit_entries(limit=10)]


def test_the_owner_deletes_one_incident_and_its_events(app):
    application, store, _ = app
    context = application.extensions["soc_employee_sm"]
    with application.app_context():
        record(context, attack_event(match(), parts(), "logged"))
    incident = store.incidents(state="all")[0][0]
    client = signed_in(application)
    page = client.post(
        "/_monitor/admin/delete",
        data={"what": "incident", "id": str(incident["id"]), "confirm": "DELETE"},
        follow_redirects=True,
    )
    assert page.status_code == 200
    assert store.incidents(state="all")[1] == 0
    assert store.search(hours=24)[1] == 0
    assert "incident.delete" in [row["action"] for row in store.audit_entries(limit=10)]


def test_an_analyst_cannot_delete_anything(app):
    application, store, _ = app
    store.create_account("watcher", __import__("soc_employee_sm.accounts", fromlist=["hash_password"]).hash_password("watch-password"), "analyst")
    client = application.test_client()
    client.post("/_monitor/login", data={"username": "watcher", "password": "watch-password"})
    response = client.post("/_monitor/admin/delete", data={"what": "event", "id": "1", "confirm": "DELETE"})
    assert response.status_code == 403


def test_nothing_prunes_the_database_on_its_own(tmp_path):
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
    context = application.extensions["soc_employee_sm"]
    with application.app_context():
        record(context, attack_event(match(), parts(), "logged"))
    from soc_employee_sm.runtime import Housekeeper

    keeper = Housekeeper(context)
    keeper._loop_once() if hasattr(keeper, "_loop_once") else None
    assert store.search(hours=24)[1] == 1

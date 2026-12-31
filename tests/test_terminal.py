import pytest

from soc_employee_sm import terminal
from soc_employee_sm.config import Settings
from soc_employee_sm.detector import Match
from soc_employee_sm.events import attack_event
from soc_employee_sm.live_settings import LiveSettings
from soc_employee_sm.payload import RequestParts
from soc_employee_sm.pipeline import record
from soc_employee_sm.storage import Store
from conftest import ROOT


@pytest.fixture
def world(tmp_path):
    settings = LiveSettings(Settings(
        database_path=str(tmp_path / "events.db"),
        rules_dir=str(ROOT / "rules"),
        ai_enabled=False,
        geoip_enabled=False,
        digest_enabled=False,
        upstream_url="https://site.example",
    ))
    store = Store(settings.database_path)
    match = Match("sqli-union-select", "UNION SELECT in a parameter", "sqli", "critical", "query", "UNION SELECT 1")
    parts = RequestParts(method="GET", path="/product", query="id=1' UNION SELECT 1", body="", cookie="", user_agent="Mozilla/5.0", header="", content_length=0, client_ip="198.51.100.23")
    from soc_employee_sm.app import create_app
    from soc_employee_sm.notifier import FakeTransport

    application = create_app(settings._current, store=store, transport=FakeTransport())
    context = application.extensions["soc_employee_sm"]
    with application.app_context():
        record(context, attack_event(match, parts, "logged"))
    return settings, store


def test_incident_rows_carry_severity_and_technique(world):
    settings, store = world
    rows, total = terminal.incident_rows(store)
    assert total == 1
    assert rows[0]["severity"] == "critical"
    assert rows[0]["technique"]["id"] == "T1190"


def test_sources_report_each_one(world):
    settings, _ = world
    rows = terminal.sources_state(settings)
    names = [row["name"] for row in rows]
    assert names == ["Web proxy", "Server logs", "Windows events", "Packet capture"]
    assert rows[0]["state"] == "live"
    assert rows[3]["state"] == "off"


def test_an_incident_can_be_handled_from_the_terminal(world):
    settings, store = world
    rows, _ = terminal.incident_rows(store)
    terminal.set_state(store, rows[0]["id"], "handled")
    assert store.incident(rows[0]["id"])["state"] == "handled"
    assert any(entry["action"] == "incident.state" for entry in store.audit_entries(limit=5))


def test_a_setting_changed_in_the_terminal_is_stored_and_audited(world):
    settings, store = world
    terminal.change_setting(store, settings, "alert_min_severity", "critical")
    assert settings.alert_min_severity == "critical"
    assert store.settings_overrides()["alert_min_severity"] == "critical"
    assert any(entry["action"] == "settings.update" for entry in store.audit_entries(limit=5))


def test_an_unknown_setting_is_refused(world):
    settings, store = world
    with pytest.raises(ValueError):
        terminal.change_setting(store, settings, "telegram_bot_token", "x")


def test_a_bad_value_is_refused(world):
    settings, store = world
    with pytest.raises((ValueError, TypeError)):
        terminal.change_setting(store, settings, "console_lock_attempts", "not-a-number")


def test_the_snapshot_works_without_a_terminal(world, capsys, tmp_path):
    settings, store = world
    (tmp_path / ".env").write_text("DATABASE_PATH=%s\nUPSTREAM_URL=https://site.example\n" % settings.database_path)
    code = terminal.main(["--dir", str(tmp_path), "--once"])
    output = capsys.readouterr().out
    assert code == 0
    assert "SOC-EMPLOYEE-SM" in output
    assert "Open incidents" in output
    assert "Packet capture" in output
    assert "Incidents" in output


def test_the_terminal_is_not_required_for_the_rest(tmp_path):
    code = terminal.main(["--dir", str(tmp_path)])
    assert code in (0, 1)

import json

import pytest

from soc_employee_sm import sources
from soc_employee_sm.app import create_app
from soc_employee_sm.config import Settings
from soc_employee_sm.notifier import FakeTransport
from soc_employee_sm.storage import Store
from conftest import ROOT


def test_a_sudo_line_is_a_privileged_command():
    record = sources.parse_linux("Dec 31 02:00:01 host sudo: omar : TTY=pts/0 ; PWD=/home/omar ; USER=root ; COMMAND=/bin/systemctl restart nginx")
    assert record["rule_id"] == "linux-sudo"
    assert record["technique"] == "T1548.003"
    assert "systemctl restart nginx" in record["detail"]


def test_a_successful_login_is_recorded_with_its_source():
    record = sources.parse_linux("Dec 31 02:00:02 host sshd[9]: Accepted password for omar from 198.51.100.31 port 51234 ssh2")
    assert record["rule_id"] == "linux-login-success"
    assert record["ip"] == "198.51.100.31"
    assert record["user"] == "omar"


def test_a_failed_login_is_a_brute_force_signal():
    record = sources.parse_linux("Dec 31 02:00:03 host sshd[9]: Failed password for root from 198.51.100.44 port 40222 ssh2")
    assert record["rule_id"] == "auth-failure"
    assert record["ip"] == "198.51.100.44"
    assert record["severity"] == "high"


def test_a_service_change_is_recorded():
    record = sources.parse_linux("Dec 31 02:00:04 host systemd[1]: systemctl enable backdoor.service")
    assert record["rule_id"] == "linux-service-change"
    assert record["technique"] == "T1543.002"


def test_unrelated_lines_are_ignored():
    assert sources.parse_linux("Dec 31 02:00:05 host kernel: [12345.6] eth0 link up") is None


def test_windows_failed_logon_is_normalised():
    line = json.dumps({"EventID": 4625, "TimeCreated": "2026-12-31T02:00:00Z", "Computer": "DC01", "Data": {"TargetUserName": "administrator", "IpAddress": "198.51.100.77"}})
    record = sources.parse_windows(line)
    assert record["rule_id"] == "win-logon-failure"
    assert record["severity"] == "high"
    assert record["technique"] == "T1110.001"
    assert record["ip"] == "198.51.100.77"
    assert record["user"] == "administrator"


def test_windows_service_install_is_normalised():
    line = json.dumps({"EventID": 7045, "Computer": "DC01", "Data": {"ServiceName": "RemoteTool", "TargetUserName": "SYSTEM"}})
    record = sources.parse_windows(line)
    assert record["rule_id"] == "win-service-installed"
    assert record["technique"] == "T1543.003"
    assert "RemoteTool" in record["detail"]


def test_windows_account_creation_and_deletion():
    created = sources.parse_windows(json.dumps({"EventID": 4720, "Data": {"TargetUserName": "temp-admin"}}))
    deleted = sources.parse_windows(json.dumps({"EventID": 4726, "Data": {"TargetUserName": "temp-admin"}}))
    assert created["rule_id"] == "win-account-created"
    assert deleted["rule_id"] == "win-account-deleted"


def test_unknown_or_malformed_windows_lines_are_ignored():
    assert sources.parse_windows(json.dumps({"EventID": 1})) is None
    assert sources.parse_windows("not json") is None
    assert sources.parse_windows("") is None


def test_the_source_is_chosen_from_the_file_name():
    assert sources.source_for("/var/log/auth.log") == "linux"
    assert sources.source_for("/var/log/security.jsonl") == "windows"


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
        log_watch_enabled=True,
        log_sources="",
        windows_events_enabled=True,
        windows_events_path=str(tmp_path / "security.jsonl"),
        upstream_url="http://127.0.0.1:9",
    )
    (tmp_path / "security.jsonl").write_text(
        json.dumps({"EventID": 4625, "Computer": "DC01", "Data": {"TargetUserName": "administrator", "IpAddress": "198.51.100.77"}}) + "\n"
        + json.dumps({"EventID": 7045, "Computer": "DC01", "Data": {"ServiceName": "RemoteTool"}}) + "\n",
        encoding="utf-8",
    )
    store = Store(settings.database_path)
    application = create_app(settings, store=store, transport=FakeTransport())
    application.config["TESTING"] = True
    return application, store


def test_a_windows_log_feeds_the_same_pipeline(app):
    application, store = app
    watcher = application.extensions["soc_employee_sm"].logwatch
    with application.app_context():
        watcher.poll_once()
    events, total = store.search(hours=24)
    assert total == 2
    rule_ids = {event["rule_id"] for event in events}
    assert rule_ids == {"win-logon-failure", "win-service-installed"}
    incidents, incident_total = store.incidents(state="all")
    assert incident_total == 2
    assert all(incident["ip"] in ("198.51.100.77", "") for incident in incidents)


def test_the_status_reports_a_missing_windows_file(app, tmp_path):
    application, _ = app
    (tmp_path / "security.jsonl").unlink()
    state = application.extensions["soc_employee_sm"].logwatch.state()
    assert state["windows_enabled"] is True
    assert state["windows_present"] is False


def test_the_console_shows_the_sources(app):
    application, _ = app
    client = application.test_client()
    client.post("/_monitor/login", data={"password": "test-password"})
    page = client.get("/_monitor/admin/status")
    assert b"What is running" in page.data
    assert b"Windows Event Log" in page.data
    assert b"Raw packet capture" in page.data

import json

import pytest

from soc_employee_sm import requirements, sources
from soc_employee_sm.app import create_app
from soc_employee_sm.config import Settings
from soc_employee_sm.notifier import FakeTransport
from soc_employee_sm.storage import Store
from conftest import ROOT


def test_requirements_report_the_facts():
    rows = requirements.checks(capture_available=False, log_paths=["/var/log/auth.log"], windows_path="")
    names = [row["name"] for row in rows]
    assert any("Python" in name for name in names)
    assert any("Memory" in name for name in names)
    assert any("Disk" in name for name in names)
    assert any("packet capture" in name for name in names)
    assert requirements.summary(rows) in ("ok", "warn")


def test_a_missing_log_file_is_a_warning_not_a_failure():
    rows = requirements.checks(capture_available=True, log_paths=["/nope/access.log"], windows_path="")
    log_row = next(row for row in rows if row["name"].startswith("Log sources"))
    assert log_row["status"] == "warn"
    assert "0 of 1" in log_row["detail"]


def test_package_manager_detection_is_safe():
    assert requirements.package_manager() in ("apt-get", "dnf", "yum", "zypper", "apk", "")


def test_caddy_json_access_log_is_parsed():
    line = json.dumps({
        "level": "info",
        "msg": "handled request",
        "request": {"method": "GET", "uri": "/admin?id=1%27+UNION+SELECT+1", "remote_ip": "198.51.100.61", "headers": {"User-Agent": ["sqlmap/1.8"]}},
        "status": 200,
    })
    parsed = sources.parse_caddy(line)
    assert parsed["method"] == "GET"
    assert parsed["path"] == "/admin"
    assert parsed["ip"] == "198.51.100.61"
    assert parsed["user_agent"] == "sqlmap/1.8"


def test_a_json_line_that_is_not_an_access_log_is_ignored():
    assert sources.parse_caddy(json.dumps({"EventID": 4625})) is None
    assert sources.parse_caddy("plain combined line") is None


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
    application = create_app(settings, store=store, transport=FakeTransport(), env_path=str(tmp_path / ".env"))
    application.config["TESTING"] = True
    return application, store


def signed_in(application):
    client = application.test_client()
    client.post("/_monitor/login", data={"password": "test-password"})
    return client


def test_the_requirements_are_shown_in_the_console(app):
    application, _ = app
    page = signed_in(application).get("/_monitor/admin/status")
    assert b"Requirements" in page.data
    assert b"Python 3.10" in page.data
    assert b"Root" in page.data


def test_a_caddy_log_feeds_the_pipeline(app, tmp_path):
    application, store = app
    context = application.extensions["soc_employee_sm"]
    log = tmp_path / "caddy.log"
    log.write_text(json.dumps({
        "request": {"method": "GET", "uri": "/.env", "remote_ip": "198.51.100.62", "headers": {"User-Agent": ["Mozilla/5.0"]}},
        "status": 404,
    }) + "\n", encoding="utf-8")
    context.settings.update(log_sources=str(log), log_watch_enabled=True, log_format="auto")
    with application.app_context():
        context.logwatch.poll_once()
    events, total = store.search(hours=24)
    assert total >= 1
    assert events[0]["ip"] == "198.51.100.62"


def test_a_line_in_an_unknown_format_is_skipped_not_fatal(app, tmp_path):
    application, store = app
    context = application.extensions["soc_employee_sm"]
    log = tmp_path / "weird.log"
    log.write_text("this line is in no known format at all\n", encoding="utf-8")
    context.settings.update(log_sources=str(log), log_watch_enabled=True)
    with application.app_context():
        assert context.logwatch.poll_once() == []
    assert context.logwatch.skipped >= 1


def test_the_gemini_key_can_be_saved_from_the_console_and_is_masked(app):
    application, store = app
    client = signed_in(application)
    response = client.post("/_monitor/admin/settings", data={
        "mode": "alert",
        "alert_min_severity": "high",
        "upstream_url": "https://site.example",
        "gemini_api_key": "AIzaTESTKEY1234567890abcdefg",
        "ai_enabled": "1",
    }, follow_redirects=True)
    assert response.status_code == 200
    context = application.extensions["soc_employee_sm"]
    assert context.settings.gemini_api_key == "AIzaTESTKEY1234567890abcdefg"
    assert b"AIzaTESTKEY1234567890abcdefg" not in response.data
    assert b"leave blank to keep it" in response.data


def test_a_blank_key_keeps_the_saved_one(app):
    application, store = app
    client = signed_in(application)
    client.post("/_monitor/admin/settings", data={"mode": "alert", "alert_min_severity": "high", "upstream_url": "https://site.example", "gemini_api_key": "AIzaKEEPKEY1234567890"})
    client.post("/_monitor/admin/settings", data={"mode": "alert", "alert_min_severity": "high", "upstream_url": "https://site.example", "gemini_api_key": ""})
    assert application.extensions["soc_employee_sm"].settings.gemini_api_key == "AIzaKEEPKEY1234567890"


def test_an_unknown_log_format_is_refused():
    settings = Settings(log_format="klingon")
    from soc_employee_sm.config import validate_settings

    with pytest.raises(ValueError):
        validate_settings(settings)

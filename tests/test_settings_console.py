import re

import pytest

from soc_employee_sm import settings_registry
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


def tmp_path_of(application):
    from pathlib import Path

    return Path(application.extensions["soc_employee_sm"].env_path).parent


def test_every_registry_field_exists_on_settings():
    names = {field[0] for field in settings_registry.fields()}
    settings = Settings()
    for name in names:
        assert hasattr(settings, name), name


def test_the_page_lists_every_group_and_the_server_only_values(app):
    application, _ = app
    page = signed_in(application).get("/_monitor/admin/settings")
    assert page.status_code == 200
    for group in settings_registry.groups():
        assert group["title"].encode() in page.data
    assert b"Set on the server" in page.data
    assert b"Telegram bot token" in page.data
    assert b"Admin password" in page.data


def test_a_change_from_the_console_applies_without_a_restart(app):
    application, store = app
    client = signed_in(application)
    response = client.post("/_monitor/admin/settings", data={
        "mode": "alert",
        "alert_min_severity": "high",
        "ip_blocking_enabled": "1",
        "ip_block_threshold": "2",
        "console_lock_attempts": "3",
        "packet_capture_enabled": "",
        "log_watch_enabled": "1",
        "log_sources": "/var/log/auth.log",
        "upstream_url": "https://site.example",
        "digest_time": "07:15",
    }, follow_redirects=True)
    assert response.status_code == 200
    context = application.extensions["soc_employee_sm"]
    assert context.settings.ip_blocking_enabled is True
    assert context.settings.ip_block_threshold == 2
    assert context.settings.console_lock_attempts == 3
    assert context.settings.log_watch_enabled is True
    assert context.settings.upstream_url == "https://site.example"
    assert "UPSTREAM_URL=https://site.example" in (tmp_path_of(application) / ".env").read_text()
    assert context.settings.packet_capture_enabled is False
    assert any(entry["action"] == "settings.update" for entry in store.audit_entries(limit=10))


def test_an_invalid_value_is_refused_and_nothing_changes(app):
    application, store = app
    client = signed_in(application)
    response = client.post("/_monitor/admin/settings", data={
        "mode": "banana",
        "alert_min_severity": "high",
        "upstream_url": "https://site.example",
    })
    assert response.status_code == 200
    assert b"not valid" in response.data or b"must be alert or block" in response.data
    assert application.extensions["soc_employee_sm"].settings.mode == "alert"


def test_a_bad_upstream_is_refused(app):
    application, _ = app
    client = signed_in(application)
    response = client.post("/_monitor/admin/settings", data={
        "mode": "alert",
        "alert_min_severity": "high",
        "upstream_url": "not-a-url",
    })
    assert b"http:// or https://" in response.data


def test_the_console_lists_the_log_and_packet_switches(app):
    application, _ = app
    page = signed_in(application).get("/_monitor/admin/settings")
    assert b"Log sources" in page.data
    assert b"Raw packet capture" in page.data
    assert b"Windows Event Log" in page.data

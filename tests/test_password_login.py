# SOC-EMPLOYEE-SM
# © 2026 Mohamed Abu Al-Saud Izzat. All rights reserved. @A_Y_TR
import pytest

from soc_employee_sm.accounts import hash_password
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
        dashboard_password="owner-password",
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


def test_the_sign_in_page_has_no_username_field(app):
    application, _ = app
    page = application.test_client().get("/_monitor/login")
    assert page.status_code == 200
    assert b'name="username"' not in page.data
    assert b'name="password"' in page.data
    assert b"Sign in with the password the installer printed." in page.data


def test_the_password_alone_signs_the_owner_in(app):
    application, _ = app
    client = application.test_client()
    response = client.post("/_monitor/login", data={"password": "owner-password"})
    assert response.status_code == 302
    assert response.headers["Location"].endswith("/_monitor/")
    assert client.get("/_monitor/").status_code == 200


def test_a_wrong_password_is_refused(app):
    application, _ = app
    response = application.test_client().post("/_monitor/login", data={"password": "not-the-password"})
    assert response.status_code == 200
    assert b"Wrong password" in response.data


def test_an_empty_password_is_refused(app):
    application, _ = app
    response = application.test_client().post("/_monitor/login", data={"password": ""})
    assert response.status_code == 200
    assert b"Wrong password" in response.data


def test_each_team_account_signs_in_with_its_own_password(app):
    application, store = app
    store.create_account("watcher", hash_password("watch-password"), "analyst")
    client = application.test_client()
    assert client.post("/_monitor/login", data={"password": "watch-password"}).status_code == 302
    dashboard = client.get("/_monitor/")
    assert dashboard.status_code == 200
    assert b"Admin" not in dashboard.data
    assert client.get("/_monitor/admin/status").status_code == 403


def test_the_owner_still_reaches_the_admin_pages(app):
    application, _ = app
    client = application.test_client()
    client.post("/_monitor/login", data={"password": "owner-password"})
    assert client.get("/_monitor/admin/status").status_code == 200


def test_the_audit_trail_names_the_account_that_signed_in(app):
    application, store = app
    store.create_account("watcher", hash_password("watch-password"), "analyst")
    application.test_client().post("/_monitor/login", data={"password": "watch-password"})
    entries = store.audit_entries(limit=5)
    assert entries[0]["action"] == "login.success"
    assert entries[0]["actor"] == "watcher"


def test_a_wrong_password_is_audited_without_a_username(app):
    application, store = app
    application.test_client().post("/_monitor/login", data={"password": "nope"})
    entries = store.audit_entries(limit=5)
    assert entries[0]["action"] == "login.failure"
    assert entries[0]["actor"] == "anonymous"


def test_the_lockout_still_counts_with_password_only(app):
    application, _ = app
    client = application.test_client()
    for _ in range(4):
        assert client.post("/_monitor/login", data={"password": "nope"}).status_code == 200
    response = client.post("/_monitor/login", data={"password": "nope"})
    assert response.status_code == 429
    assert b"Console locked" in response.data
    assert client.post("/_monitor/login", data={"password": "owner-password"}).status_code == 429

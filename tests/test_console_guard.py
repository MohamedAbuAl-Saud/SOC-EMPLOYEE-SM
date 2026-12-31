# SOC-EMPLOYEE-SM
# © 2026 Mohamed Abu Al-Saud Izzat. All rights reserved. @A_Y_TR
import re

import pytest

from soc_employee_sm.app import create_app
from soc_employee_sm.config import Settings
from soc_employee_sm.console_guard import ConsoleGuard
from soc_employee_sm.notifier import FakeTransport
from soc_employee_sm.storage import Store
from conftest import ROOT

PUBLIC = "45.83.12.9"
OTHER = "45.83.12.10"


class Clock:
    def __init__(self, start=1_800_000_000.0):
        self.now = start

    def __call__(self):
        return self.now

    def advance(self, seconds):
        self.now += seconds


@pytest.fixture
def clock():
    return Clock()


@pytest.fixture
def app(tmp_path, clock):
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
    application = create_app(settings, store=store, transport=FakeTransport(), clock=clock)
    application.config["TESTING"] = True
    return application, store


def sign_in(application, password="test-password", ip=PUBLIC):
    return application.test_client().post(
        "/_monitor/login",
        data={"username": "owner", "password": password},
        headers={"X-Forwarded-For": ip},
    )


def wrong(application, times, ip=PUBLIC):
    response = None
    for _ in range(times):
        response = sign_in(application, "wrong-password", ip)
    return response


def test_guard_counts_and_locks(clock):
    settings = Settings(console_lock_attempts=5, console_lock_minutes=60, console_suspicious_attempts=3)
    guard = ConsoleGuard(settings, None, None, clock)
    for _ in range(4):
        outcome = guard.failure(PUBLIC)
        assert outcome["locked"] is False
    outcome = guard.failure(PUBLIC)
    assert outcome["locked"] is True
    assert guard.locked(PUBLIC) is True
    assert 3590 <= guard.lock_seconds(PUBLIC) <= 3600
    clock.advance(3601)
    assert guard.locked(PUBLIC) is False


def test_guard_blocks_after_repeated_suspicion(clock):
    settings = Settings(console_suspicious_attempts=3, console_block_hours=48)
    guard = ConsoleGuard(settings, None, None, clock)
    assert guard.suspicion(PUBLIC, "probe")["blocked"] is False
    assert guard.suspicion(PUBLIC, "probe")["blocked"] is False
    outcome = guard.suspicion(PUBLIC, "probe")
    assert outcome["blocked"] is True
    assert guard.blocked(PUBLIC) is True
    assert guard.block_seconds(PUBLIC) > 47 * 3600


def test_private_address_is_never_written_to_the_block_list(tmp_path, clock):
    settings = Settings(database_path=str(tmp_path / "events.db"), rules_dir=str(ROOT / "rules"), console_suspicious_attempts=1)
    store = Store(settings.database_path)
    guard = ConsoleGuard(settings, __import__("soc_employee_sm.blocklist", fromlist=["BlockList"]).BlockList(store, settings), None, clock)
    guard.suspicion("127.0.0.1", "probe")
    assert guard.blocked("127.0.0.1") is True
    assert store.active_blocks() == []


def test_normal_console_use_raises_nothing(app):
    application, store = app
    client = application.test_client()
    page = client.get("/_monitor/login", headers={"X-Forwarded-For": PUBLIC})
    assert page.status_code == 200
    assert b"Sign in" in page.data
    response = sign_in(application)
    assert response.status_code == 302
    dashboard = application.test_client().get(
        "/_monitor/",
        headers={"X-Forwarded-For": PUBLIC},
    )
    assert dashboard.status_code == 302
    assert store.stats(24)["per_ip"] == []
    assert store.incidents(state="all")[1] == 0
    assert application.extensions["soc_employee_sm"].console_guard.state() == []


def test_five_wrong_passwords_lock_the_source(app):
    application, store = app
    response = wrong(application, 4)
    assert b"Wrong password" in response.data
    response = wrong(application, 1)
    assert response.status_code == 429
    assert b"Console locked" in response.data
    assert b"60 minutes" in response.data
    guard = application.extensions["soc_employee_sm"].console_guard
    assert guard.locked(PUBLIC) is True
    actions = [row["action"] for row in store.audit_entries(limit=20)]
    assert "console.lock" in actions
    assert store.incidents(state="all")[1] >= 1


def test_a_correct_password_does_not_skip_the_lock(app):
    application, _ = app
    wrong(application, 5)
    response = sign_in(application)
    assert response.status_code == 429
    assert b"Console locked" in response.data


def test_the_lock_lifts_after_the_hour(app, clock):
    application, _ = app
    wrong(application, 5)
    clock.advance(3601)
    response = sign_in(application)
    assert response.status_code == 302


def test_other_addresses_are_not_affected_by_a_lock(app):
    application, _ = app
    wrong(application, 5, ip=PUBLIC)
    response = sign_in(application, ip=OTHER)
    assert response.status_code == 302


def test_attempts_during_the_lock_block_the_address_for_two_days(app, clock):
    application, store = app
    wrong(application, 5, ip=PUBLIC)
    guard = application.extensions["soc_employee_sm"].console_guard
    assert guard.locked(PUBLIC) is True
    for _ in range(2):
        response = sign_in(application, ip=PUBLIC)
        assert response.status_code == 429
    response = sign_in(application, ip=PUBLIC)
    assert response.status_code == 403
    assert b"Address blocked" in response.data
    assert guard.blocked(PUBLIC) is True
    assert 47 * 3600 < guard.block_seconds(PUBLIC) <= 48 * 3600
    blocks = store.active_blocks()
    assert [row["ip"] for row in blocks] == [PUBLIC]
    assert "48" in blocks[0]["reason"] or "console" in blocks[0]["reason"]
    actions = [row["action"] for row in store.audit_entries(limit=40)]
    assert "console.block" in actions


def test_a_blocked_address_cannot_sign_in_or_reach_the_site(app, clock):
    application, _ = app
    wrong(application, 5, ip=PUBLIC)
    for _ in range(3):
        sign_in(application, ip=PUBLIC)
    client = application.test_client()
    assert client.get("/_monitor/login", headers={"X-Forwarded-For": PUBLIC}).status_code == 403
    assert client.get("/", headers={"X-Forwarded-For": PUBLIC}).status_code == 403
    assert client.get("/_monitor/health", headers={"X-Forwarded-For": PUBLIC}).status_code == 200
    assert client.get("/_monitor/login", headers={"X-Forwarded-For": OTHER}).status_code == 200


def test_an_attack_payload_against_the_console_blocks_the_source(app):
    application, store = app
    client = application.test_client()
    response = client.get(
        "/_monitor/login",
        query_string={"next": "/x' UNION SELECT password FROM accounts--"},
        headers={"X-Forwarded-For": PUBLIC},
    )
    assert response.status_code == 403
    assert b"Address blocked" in response.data
    assert application.extensions["soc_employee_sm"].console_guard.blocked(PUBLIC) is True
    assert [row["ip"] for row in store.active_blocks()] == [PUBLIC]
    assert store.incidents(state="all")[1] >= 1


def test_a_payload_in_the_username_blocks_the_source(app):
    application, store = app
    response = application.test_client().post(
        "/_monitor/login",
        data={"username": "' OR 1=1--", "password": "x"},
        headers={"X-Forwarded-For": PUBLIC},
    )
    assert response.status_code == 403
    assert [row["ip"] for row in store.active_blocks()] == [PUBLIC]


def test_a_signed_in_analyst_may_search_for_payloads(app):
    application, store = app
    client = application.test_client()
    response = client.post(
        "/_monitor/login",
        data={"username": "owner", "password": "test-password"},
        headers={"X-Forwarded-For": PUBLIC},
    )
    assert response.status_code == 302
    page = client.get(
        "/_monitor/",
        query_string={"q": "' UNION SELECT password FROM accounts--"},
        headers={"X-Forwarded-For": PUBLIC},
    )
    assert page.status_code == 200
    assert store.active_blocks() == []


def test_the_owner_can_unblock_the_address(app):
    application, store = app
    wrong(application, 5, ip=PUBLIC)
    for _ in range(3):
        sign_in(application, ip=PUBLIC)
    assert store.active_blocks()
    client = application.test_client()
    client.post("/_monitor/login", data={"username": "owner", "password": "test-password"})
    page = client.post(
        "/_monitor/admin/blocks",
        data={"action": "unblock", "ip": PUBLIC},
        follow_redirects=True,
    )
    assert page.status_code == 200
    assert store.active_blocks() == []
    assert application.extensions["soc_employee_sm"].console_guard.blocked(PUBLIC) is False
    fresh = application.test_client()
    assert fresh.get("/_monitor/login", headers={"X-Forwarded-For": PUBLIC}).status_code == 200


def test_the_thresholds_come_from_settings(tmp_path, clock):
    settings = Settings(
        database_path=str(tmp_path / "events.db"),
        rules_dir=str(ROOT / "rules"),
        dashboard_password="test-password",
        secret_key="test-secret",
        ai_enabled=False,
        geoip_enabled=False,
        digest_enabled=False,
        console_lock_attempts=2,
        console_lock_minutes=5,
        upstream_url="http://127.0.0.1:9",
    )
    store = Store(settings.database_path)
    application = create_app(settings, store=store, transport=FakeTransport(), clock=clock)
    application.config["TESTING"] = True
    response = wrong(application, 2)
    assert response.status_code == 429
    assert b"5 minutes" in response.data


def test_the_guard_lists_what_it_is_holding(app):
    application, _ = app
    wrong(application, 5, ip=PUBLIC)
    rows = application.extensions["soc_employee_sm"].console_guard.state()
    assert rows[0]["ip"] == PUBLIC
    assert rows[0]["kind"] == "locked"
    assert rows[0]["minutes"] > 0


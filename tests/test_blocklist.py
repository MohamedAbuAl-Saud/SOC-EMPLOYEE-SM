# SOC-EMPLOYEE-SM
# © 2026 Mohamed Abu Al-Saud Izzat. All rights reserved. @A_Y_TR
from dataclasses import replace

import pytest

from soc_employee_sm.app import create_app
from soc_employee_sm.blocklist import BlockList, is_blockable
from soc_employee_sm.config import Settings
from soc_employee_sm.detector import Match
from soc_employee_sm.events import attack_event
from soc_employee_sm.notifier import FakeTransport
from soc_employee_sm.storage import Store
from conftest import ROOT, build_parts


def settings(tmp_path, **overrides):
    options = dict(
        database_path=str(tmp_path / "events.db"),
        rules_dir=str(ROOT / "rules"),
        dashboard_password="owner-password",
        secret_key="x",
        telegram_enabled=False,
        ai_enabled=False,
        geoip_enabled=False,
        digest_enabled=False,
        upstream_url="http://127.0.0.1:9",
        ip_blocking_enabled=True,
        ip_block_threshold=2,
        ip_block_minutes=30,
    )
    options.update(overrides)
    return Settings(**options)


def add_incident(store, ip="8.8.8.8", severity="high", category="sqli", count=1, rule_id="sqli-union-select"):
    parts = build_parts(path="/search", query="q=1 UNION SELECT 1", ip=ip)
    match = Match(rule_id, "UNION SELECT in a parameter", category, severity, "query", "q=1 UNION SELECT 1")
    event = attack_event(match, parts, "logged")
    incident_id = 0
    for _ in range(count):
        stored = replace(event, id=store.add(event))
        incident_id, _ = store.attach_incident(stored, 30)
        store.set_incident(stored.id, incident_id)
    store.set_escalation(incident_id, True, "high severity")
    return incident_id


def test_private_and_reserved_ranges_are_not_blockable():
    assert is_blockable("8.8.8.8") is True
    assert is_blockable("192.168.1.5") is False
    assert is_blockable("10.0.0.1") is False
    assert is_blockable("127.0.0.1") is False
    assert is_blockable("not-an-ip") is False


def test_block_after_threshold_confirmed_incidents(tmp_path):
    store = Store(tmp_path / "events.db")
    blocks = BlockList(store, settings(tmp_path))
    first = add_incident(store, rule_id="sqli-union-select")
    assert blocks.consider(store.incident(first)) is None
    second = add_incident(store, rule_id="xss-script-tag")
    assert blocks.consider(store.incident(second)) == "8.8.8.8"
    assert blocks.is_blocked("8.8.8.8") is True
    assert any(entry["action"] == "ip.block" for entry in store.audit_entries(limit=10))


def test_no_block_for_private_address(tmp_path):
    store = Store(tmp_path / "events.db")
    blocks = BlockList(store, settings(tmp_path))
    first = add_incident(store, ip="192.168.0.10")
    second = add_incident(store, ip="192.168.0.10", rule_id="xss-script-tag")
    assert blocks.consider(store.incident(first)) is None
    assert blocks.consider(store.incident(second)) is None
    assert blocks.active() == []


def test_no_block_when_disabled(tmp_path):
    store = Store(tmp_path / "events.db")
    blocks = BlockList(store, settings(tmp_path, ip_blocking_enabled=False))
    first = add_incident(store)
    add_incident(store, rule_id="xss-script-tag")
    assert blocks.consider(store.incident(first)) is None
    assert blocks.is_blocked("8.8.8.8") is False


def test_no_block_for_unconfirmed_incident(tmp_path):
    store = Store(tmp_path / "events.db")
    blocks = BlockList(store, settings(tmp_path))
    incident_id = add_incident(store)
    store.set_escalation(incident_id, False, "single low confidence event")
    assert blocks.consider(store.incident(incident_id)) is None


def test_block_expires(tmp_path):
    store = Store(tmp_path / "events.db")
    blocks = BlockList(store, settings(tmp_path, ip_block_minutes=1))
    blocks.block("8.8.8.8", "test", actor="owner", minutes=1)
    assert blocks.is_blocked("8.8.8.8") is True
    store.add_block("8.8.8.8", "expired test", "owner", -1)
    store.expire_blocks()
    assert blocks.is_blocked("8.8.8.8") is False


def test_manual_unblock_is_audited(tmp_path):
    store = Store(tmp_path / "events.db")
    blocks = BlockList(store, settings(tmp_path))
    blocks.block("8.8.8.8", "test", actor="owner")
    blocks.unblock("8.8.8.8", actor="owner")
    assert blocks.is_blocked("8.8.8.8") is False
    actions = [entry["action"] for entry in store.audit_entries(limit=10)]
    assert "ip.block" in actions and "ip.unblock" in actions


def test_blocking_refuses_private_range(tmp_path):
    store = Store(tmp_path / "events.db")
    blocks = BlockList(store, settings(tmp_path))
    with pytest.raises(ValueError):
        blocks.block("10.1.2.3", "manual", actor="owner")


def test_blocked_client_gets_the_block_page(tmp_path):
    settings_obj = settings(tmp_path, mode="block")
    store = Store(settings_obj.database_path)
    app = create_app(settings_obj, store=store, transport=FakeTransport())
    app.config["TESTING"] = True
    context = app.extensions["soc_employee_sm"]
    context.blocklist.block("8.8.8.8", "test", actor="owner")
    response = app.test_client().get("/", headers={"X-Forwarded-For": "8.8.8.8"})
    assert response.status_code == 403
    assert b"blocked" in response.data.lower()


def test_alert_is_sent_whether_or_not_blocking_is_on(tmp_path):
    settings_obj = settings(tmp_path, ip_blocking_enabled=False, telegram_enabled=True, telegram_bot_token="t", telegram_chat_id="1")
    store = Store(settings_obj.database_path)
    transport = FakeTransport()
    app = create_app(settings_obj, store=store, transport=transport)
    app.config["TESTING"] = True
    app.extensions["soc_employee_sm"].notifier.start()
    try:
        app.test_client().get("/search?q=1%20UNION%20SELECT%20pass%20FROM%20users", headers={"X-Forwarded-For": "8.8.8.8"})
        app.test_client().get("/search?q=1%20UNION%20SELECT%20pass%20FROM%20users", headers={"X-Forwarded-For": "8.8.8.8"})
        app.extensions["soc_employee_sm"].notifier.flush()
        assert len(transport.messages) >= 1
        assert app.extensions["soc_employee_sm"].blocklist.active() == []
    finally:
        app.extensions["soc_employee_sm"].notifier.stop()


def test_admin_console_lists_and_unblocks(tmp_path):
    settings_obj = settings(tmp_path)
    store = Store(settings_obj.database_path)
    app = create_app(settings_obj, store=store, transport=FakeTransport())
    app.config["TESTING"] = True
    client = app.test_client()
    client.post("/_monitor/login", data={"username": "owner", "password": "owner-password"})
    client.post("/_monitor/admin/blocks", data={"action": "block", "ip": "8.8.8.8", "reason": "manual"})
    page = client.get("/_monitor/admin/blocks")
    assert b"8.8.8.8" in page.data
    client.post("/_monitor/admin/blocks", data={"action": "unblock", "ip": "8.8.8.8"})
    assert store.active_blocks() == []

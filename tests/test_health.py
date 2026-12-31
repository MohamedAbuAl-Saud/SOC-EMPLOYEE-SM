# SOC-EMPLOYEE-SM
# © 2026 Mohamed Abu Al-Saud Izzat. All rights reserved. @A_Y_TR
import requests

from soc_employee_sm.config import Settings
from soc_employee_sm.health import HealthMonitor
from soc_employee_sm.notifier import FakeTransport, Notifier
from soc_employee_sm.storage import Store
from soc_employee_sm.throttle import AlertThrottle


class Clock:
    def __init__(self):
        self.now = 1000.0

    def __call__(self):
        return self.now


class Up:
    status_code = 200


def build(tmp_path, getter, threshold=2):
    settings = Settings(
        database_path=str(tmp_path / "events.db"),
        health_failure_threshold=threshold,
        health_check_path="/health",
        health_check_timeout_seconds=1,
    )
    store = Store(settings.database_path)
    notifier = Notifier(FakeTransport(), AlertThrottle(0), False, "low")
    monitor = HealthMonitor(settings, store, notifier, getter=getter, clock=Clock())
    return monitor, store


def failing():
    raise requests.ConnectionError("connection refused")


def test_no_alert_below_threshold(tmp_path):
    monitor, store = build(tmp_path, failing, threshold=3)
    assert monitor.check_once() is None
    assert monitor.check_once() is None
    rows, _ = store.search(hours=1, limit=10)
    assert rows == []


def test_down_alert_then_recovery(tmp_path):
    state = {"fail": True}

    def getter():
        if state["fail"]:
            raise requests.ConnectionError("connection refused")
        return Up()

    monitor, store = build(tmp_path, getter, threshold=2)
    assert monitor.check_once() is None
    down_event = monitor.check_once()
    assert down_event.rule_id == "site-down"
    assert monitor.state()["down"] is True
    assert monitor.check_once() is None
    state["fail"] = False
    recovered = monitor.check_once()
    assert recovered.rule_id == "site-recovered"
    assert monitor.state()["down"] is False
    rows, _ = store.search(hours=1, limit=10)
    assert {row["rule_id"] for row in rows} == {"site-down", "site-recovered"}


def test_server_error_counts_as_down(tmp_path):
    class Broken:
        status_code = 503

    monitor, store = build(tmp_path, lambda: Broken(), threshold=1)
    event = monitor.check_once()
    assert event.rule_id == "site-down"
    assert "503" in event.snippet


def test_timeout_counts_as_down(tmp_path):
    def slow():
        raise requests.Timeout("too slow")

    monitor, _ = build(tmp_path, slow, threshold=1)
    event = monitor.check_once()
    assert event.rule_id == "site-down"
    assert "timed out" in event.snippet


def test_down_alert_is_grouped_by_cooldown(tmp_path):
    transport = FakeTransport()
    settings = Settings(database_path=str(tmp_path / "events.db"), health_failure_threshold=1)
    store = Store(settings.database_path)
    clock = Clock()
    notifier = Notifier(transport, AlertThrottle(60, clock), True, "low")
    monitor = HealthMonitor(settings, store, notifier, getter=failing, clock=clock)
    notifier.start()
    try:
        monitor.check_once()
        monitor.check_once()
        notifier.flush()
        assert len(transport.messages) == 1
    finally:
        notifier.stop()

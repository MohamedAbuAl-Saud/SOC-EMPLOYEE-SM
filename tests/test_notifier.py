# SOC-EMPLOYEE-SM
# © 2026 Mohamed Abu Al-Saud Izzat. All rights reserved. @A_Y_TR
from dataclasses import replace

import pytest

from soc_employee_sm.events import attack_event, error_event
from soc_employee_sm.detector import Match
from soc_employee_sm.notifier import FakeTransport, Notifier, format_alert, local_stamp
from soc_employee_sm.throttle import AlertThrottle
from conftest import build_parts


class Clock:
    def __init__(self):
        self.now = 5000.0

    def __call__(self):
        return self.now


def make_event(rule_id="sqli-union-select", severity="high", kind="attack", ip="203.0.113.9"):
    parts = build_parts(path="/search", query="q=1 UNION SELECT 1", ip=ip)
    match = Match(rule_id, "UNION SELECT in a parameter", "sqli", severity, "query", "q=1 UNION SELECT 1")
    if kind == "attack":
        return attack_event(match, parts, "logged")
    return error_event(rule_id, "Upstream returned a server error", severity, "GET /boom answered with status 500", method="GET", path="/boom", status_code=500, ip=ip)


def make_notifier(transport, clock, enabled=True, cooldown=60, analyst=None):
    throttle = AlertThrottle(cooldown, clock)
    return Notifier(transport, throttle, enabled, "medium", analyst=analyst)


def test_format_alert_labels_attack_and_error():
    attack = format_alert(make_event())
    error = format_alert(make_event(rule_id="upstream-5xx", kind="error"))
    assert "Attack event" in attack
    assert "Error event" in error
    assert "sqli-union-select" in attack
    assert "Action: logged" in attack


def test_local_stamp_converts_and_passes_through():
    assert local_stamp("2026-12-31 00:00:00").startswith("2026-")
    assert local_stamp("") == ""
    assert local_stamp("not a time") == "not a time"


def test_format_alert_includes_analysis_and_note():
    with_analysis = format_alert(make_event(), analysis="An SQL injection attempt.")
    without = format_alert(make_event(), analysis=None, ai_note="no GEMINI_API_KEY in .env")
    assert "An SQL injection attempt." in with_analysis
    assert "AI analysis is off" in without


def test_sends_first_alert_then_groups():
    clock = Clock()
    transport = FakeTransport()
    notifier = make_notifier(transport, clock)
    notifier.start()
    try:
        assert notifier.submit(make_event())
        assert notifier.submit(make_event()) is False
        assert notifier.submit(make_event()) is False
        notifier.flush()
        assert len(transport.messages) == 1
        clock.now += 61
        assert notifier.submit(make_event())
        notifier.flush()
        assert len(transport.messages) == 2
        assert "+2 similar event(s) grouped" in transport.messages[1]
    finally:
        notifier.stop()


def test_cooldown_is_per_incident_signature():
    clock = Clock()
    transport = FakeTransport()
    notifier = make_notifier(transport, clock)
    notifier.start()
    try:
        first = replace(make_event(), signature="incident:1")
        second = replace(make_event(ip="198.51.100.4"), signature="incident:2")
        notifier.submit(first)
        notifier.submit(second)
        notifier.flush()
        assert len(transport.messages) == 2
    finally:
        notifier.stop()


def test_low_severity_is_skipped():
    clock = Clock()
    transport = FakeTransport()
    notifier = make_notifier(transport, clock)
    notifier.start()
    try:
        assert notifier.submit(make_event(severity="low")) is False
        notifier.flush()
        assert transport.messages == []
        assert notifier.counters()["skipped"] == 1
    finally:
        notifier.stop()


def test_transport_failure_is_counted_not_raised():
    clock = Clock()
    transport = FakeTransport(fail_times=1)
    notifier = make_notifier(transport, clock)
    notifier.start()
    try:
        notifier.submit(make_event())
        notifier.flush()
        assert notifier.counters()["failed"] == 1
        notifier.submit(replace(make_event(ip="198.51.100.8"), signature="incident:9"))
        notifier.flush()
        assert notifier.counters()["sent"] == 1
    finally:
        notifier.stop()


def test_disabled_notifier_still_analyses(store):
    class Analyst:
        def __init__(self):
            self.seen = []

        def analyse(self, event, history):
            self.seen.append(event.id)
            return "Analysis text."

        def status(self):
            return {"reason": ""}

    analyst = Analyst()
    clock = Clock()
    transport = FakeTransport()
    throttle = AlertThrottle(60, clock)
    notifier = Notifier(transport, throttle, False, "medium", analyst=analyst, store=store)
    notifier.start()
    try:
        event = replace(make_event(), id=store.add(make_event()))
        notifier.submit(event)
        notifier.flush()
        assert analyst.seen == [event.id]
        assert store.get(event.id)["analysis"] == "Analysis text."
        assert transport.messages == []
    finally:
        notifier.stop()

# SOC-EMPLOYEE-SM
# © 2026 Mohamed Abu Al-Saud Izzat. All rights reserved. @A_Y_TR
from dataclasses import replace

from soc_employee_sm.detector import Match
from soc_employee_sm.events import attack_event, error_event
from conftest import build_parts


def attack(rule_id="sqli-union-select", ip="203.0.113.9", path="/search", severity="high", ts=""):
    parts = build_parts(path=path, query="q=1 UNION SELECT 1", ip=ip)
    match = Match(rule_id, "UNION SELECT in a parameter", "sqli", severity, "query", "q=1 UNION SELECT 1")
    event = attack_event(match, parts, "logged")
    return replace(event, ts=ts) if ts else event


def error(rule_id="upstream-5xx", ip="203.0.113.9", path="/boom"):
    return error_event(rule_id, "Upstream returned a server error", "high", "GET /boom answered with status 500", method="GET", path=path, status_code=500, ip=ip)


def attach(store, event, window=30):
    stored = replace(event, id=store.add(event))
    incident_id, created = store.attach_incident(stored, window)
    store.set_incident(stored.id, incident_id)
    return incident_id, created


def test_same_rule_and_ip_shares_an_incident(store):
    first, created_first = attach(store, attack())
    second, created_second = attach(store, attack())
    assert created_first is True
    assert created_second is False
    assert first == second
    incident = store.incident(first)
    assert incident["count"] == 2


def test_different_ip_opens_a_new_incident(store):
    first, _ = attach(store, attack(ip="203.0.113.9"))
    second, created = attach(store, attack(ip="198.51.100.4"))
    assert created is True
    assert first != second


def test_different_rule_opens_a_new_incident(store):
    first, _ = attach(store, attack(rule_id="sqli-union-select"))
    second, created = attach(store, attack(rule_id="xss-script-tag"))
    assert created is True
    assert first != second


def test_window_expiry_opens_a_new_incident(store):
    old = attack(ts="2026-12-31 00:00:00")
    first, _ = attach(store, old, window=30)
    later = attack(ts="2026-12-31 02:00:00")
    second, created = attach(store, later, window=30)
    assert created is True
    assert first != second


def test_severity_escalates_inside_incident(store):
    incident_id, _ = attach(store, attack(severity="medium"))
    attach(store, attack(severity="critical"))
    assert store.incident(incident_id)["severity"] == "critical"


def test_handled_incident_does_not_absorb_new_events(store):
    incident_id, _ = attach(store, attack())
    store.set_incident_state(incident_id, "handled")
    second, created = attach(store, attack())
    assert created is True
    assert second != incident_id
    assert store.incident(incident_id)["state"] == "handled"


def test_incident_timeline_keeps_order(store):
    incident_id, _ = attach(store, attack())
    attach(store, attack())
    attach(store, attack())
    events = store.incident_events(incident_id)
    assert len(events) == 3
    assert [row["id"] for row in events] == sorted(row["id"] for row in events)


def test_upstream_errors_group_by_path(store):
    first, _ = attach(store, error(ip="203.0.113.9"))
    second, created = attach(store, error(ip="198.51.100.7"))
    assert created is False
    assert first == second
    assert store.incident(first)["count"] == 2


def test_upstream_errors_from_different_paths_are_separate(store):
    first, _ = attach(store, error(path="/boom"))
    second, created = attach(store, error(path="/checkout"))
    assert created is True
    assert first != second


def test_health_events_group_together(store):
    down = error_event("site-down", "Monitored site is down", "critical", "health check failed", signature="site-down")
    first, _ = attach(store, down)
    second, created = attach(store, down)
    assert created is False
    assert first == second


def test_open_counts_by_severity(store):
    attach(store, attack(severity="critical", ip="203.0.113.1"))
    attach(store, attack(severity="low", ip="203.0.113.2"))
    counts = store.open_incident_counts(24)
    assert counts["critical"] == 1
    assert counts["low"] == 1
    assert counts["high"] == 0


def test_state_must_be_known(store):
    incident_id, _ = attach(store, attack())
    try:
        store.set_incident_state(incident_id, "banana")
    except ValueError:
        pass
    else:
        raise AssertionError("unknown state accepted")

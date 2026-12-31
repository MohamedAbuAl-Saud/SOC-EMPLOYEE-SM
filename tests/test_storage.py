# SOC-EMPLOYEE-SM
# © 2026 Mohamed Abu Al-Saud Izzat. All rights reserved. @A_Y_TR
from dataclasses import replace

from soc_employee_sm.detector import Match
from soc_employee_sm.events import attack_event
from conftest import build_parts


def make_event(rule_id="sqli-union-select", ip="203.0.113.9", severity="high", kind="attack"):
    parts = build_parts(path="/search", query="q=1 UNION SELECT 1", ip=ip)
    match = Match(rule_id, "UNION SELECT in a parameter", "sqli", severity, "query", "q=1 UNION SELECT 1")
    return attack_event(match, parts, "logged")


def test_add_and_get(store):
    event = make_event()
    event_id = store.add(event)
    row = store.get(event_id)
    assert row["rule_id"] == "sqli-union-select"
    assert row["severity"] == "high"
    assert row["incident"] is None


def test_search_filters_by_kind_and_rule(store):
    store.add(make_event())
    store.add(make_event(rule_id="xss-script-tag"))
    rows, total = store.search(hours=1, rule_id="xss-script-tag")
    assert total == 1
    assert rows[0]["rule_id"] == "xss-script-tag"


def test_search_text_filter(store):
    store.add(make_event())
    rows, total = store.search(hours=1, text="UNION")
    assert total == 1
    rows, total = store.search(hours=1, text="nothing-here")
    assert total == 0


def test_search_hours_filter_excludes_old(store):
    event = replace(make_event(), ts="2020-01-01 00:00:00")
    store.add(event)
    _, total = store.search(hours=1)
    assert total == 0


def test_stats_group_by_rule(store):
    store.add(make_event())
    store.add(make_event())
    stats = store.stats(1)
    assert stats["totals"]["attack"] == 2
    assert stats["per_rule"][0]["total"] == 2


def test_status_update(store):
    event_id = store.add(make_event())
    store.set_status([event_id], 403)
    assert store.get(event_id)["status_code"] == 403


def test_analysis_storage(store):
    event_id = store.add(make_event())
    store.set_analysis(event_id, "Analysis text.")
    assert store.get(event_id)["analysis"] == "Analysis text."


def test_history_summary_counts_repeats(store):
    store.add(make_event())
    store.add(make_event())
    summary = store.history_summary("203.0.113.9", limit=5)
    assert "x2" in summary
    assert store.history_summary("198.51.100.1") == "none"


def test_distinct_rejects_unknown_column(store):
    try:
        store.distinct("password")
    except ValueError:
        pass
    else:
        raise AssertionError("unknown column accepted")


def test_old_events_are_never_removed_automatically(store):
    store.add(replace(make_event(), ts="2020-01-01 00:00:00"))
    store.add(make_event())
    _, total = store.search(hours=87600)
    assert total == 2


def test_the_owner_can_delete_one_event(store):
    stored = store.add(make_event())
    assert store.delete_event(stored) == 1
    _, total = store.search(hours=1)
    assert total == 0


def test_deleting_an_incident_removes_its_events(store):
    event = make_event()
    stored = store.add(event)
    incident_id, _ = store.attach_incident(event, 30)
    store.set_incident(stored, incident_id)
    assert store.delete_incident(incident_id) == 1
    _, total = store.search(hours=1)
    assert total == 0
    assert store.incident(incident_id) is None


def test_geo_cache_roundtrip(store):
    assert store.geo("8.8.8.8") is None
    store.set_geo("8.8.8.8", "United States", "US", 1000)
    assert store.geo("8.8.8.8") == ("United States", "US")

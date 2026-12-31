# SOC-EMPLOYEE-SM
# © 2026 Mohamed Abu Al-Saud Izzat. All rights reserved. @A_Y_TR
from datetime import datetime, timedelta, timezone

from soc_employee_sm.digest import Digest, downtime
from soc_employee_sm.config import Settings
from soc_employee_sm.notifier import FakeTransport


class FakeStore:
    def __init__(self, data=None):
        self.data = data or {
            "totals": {"attack": 12, "error": 3},
            "blocked": 2,
            "open": {"high": 1, "medium": 2},
            "top": [
                {"title": "UNION SELECT in a parameter", "severity": "high", "state": "open", "country": "United States", "ip": "203.0.113.9", "count": 7},
                {"title": "Monitored site is down", "severity": "critical", "state": "handled", "country": "", "ip": "monitor", "count": 1},
            ],
            "availability": [],
            "errors": 3,
        }

    def digest_data(self, since):
        return self.data


def test_digest_counts_and_titles():
    digest = Digest(Settings(digest_time="08:00"), FakeStore(), FakeTransport())
    text = digest.build()
    assert "15" in text
    assert "12 attacks" in text
    assert "3 errors" in text
    assert "UNION SELECT in a parameter" in text
    assert "3 incidents still open" in text
    assert "stayed up" in text


def test_digest_reports_downtime():
    data = FakeStore().data
    data["availability"] = [
        {"ts": "2026-12-31 02:00:00", "rule_id": "site-down"},
        {"ts": "2026-12-31 02:06:00", "rule_id": "site-recovered"},
    ]
    digest = Digest(Settings(digest_time="08:00"), FakeStore(data), FakeTransport())
    text = digest.build()
    assert "unavailable 1 time" in text
    assert "6 minutes" in text


def test_digest_pluralises_incident_counts():
    data = FakeStore().data
    data["top"] = [{"title": "Script tag", "severity": "high", "state": "open", "country": "", "ip": "203.0.113.9", "count": 6}]
    digest = Digest(Settings(digest_time="08:00"), FakeStore(data), FakeTransport())
    text = digest.build()
    assert "6 events" in text


def test_downtime_still_down_counts_to_now():
    rows = [{"ts": (datetime.now(timezone.utc) - timedelta(minutes=10)).strftime("%Y-%m-%d %H:%M:%S"), "rule_id": "site-down"}]
    count, seconds = downtime(rows, datetime.now())
    assert count == 1
    assert 540 <= seconds <= 660


def test_digest_runs_once_per_day():
    transport = FakeTransport()
    digest = Digest(Settings(digest_time="08:00", digest_enabled=True), FakeStore(), transport)
    early = datetime(2026, 12, 31, 7, 30)
    late = datetime(2026, 12, 31, 8, 5)
    assert digest.run_if_due(early) is None
    assert digest.run_if_due(late) is not None
    assert digest.run_if_due(late.replace(hour=9)) is None
    assert len(transport.messages) == 1
    tomorrow = late + timedelta(days=1)
    assert digest.run_if_due(tomorrow) is not None
    assert len(transport.messages) == 2


def test_digest_disabled_sends_nothing():
    transport = FakeTransport()
    digest = Digest(Settings(digest_enabled=False), FakeStore(), transport)
    assert digest.run_if_due(datetime(2026, 12, 31, 9, 0)) is None
    assert transport.messages == []


def test_digest_survives_transport_failure():
    digest = Digest(Settings(digest_time="08:00"), FakeStore(), FakeTransport(fail_times=1))
    assert digest.send(datetime(2026, 12, 31, 8, 1)) is None
    assert digest.failed == 1

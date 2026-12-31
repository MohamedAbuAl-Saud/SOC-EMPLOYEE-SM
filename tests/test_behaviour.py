# SOC-EMPLOYEE-SM
# © 2026 Mohamed Abu Al-Saud Izzat. All rights reserved. @A_Y_TR
from soc_employee_sm.config import Settings
from soc_employee_sm.state import BehaviourGuard, SlidingWindow
from conftest import build_parts


class Clock:
    def __init__(self):
        self.now = 1000.0

    def __call__(self):
        return self.now

    def advance(self, seconds):
        self.now += seconds


def test_brute_force_triggers_at_threshold():
    clock = Clock()
    settings = Settings(brute_force_threshold=3, brute_force_window_seconds=60)
    guard = BehaviourGuard(settings, clock)
    request = build_parts(path="/login", method="POST", body="user=a&pass=b", ip="198.51.100.7")
    assert guard.observe_request(request) == []
    assert guard.observe_request(request) == []
    found = guard.observe_request(request)
    assert [match.rule_id for match in found] == ["brute-force-login"]


def test_brute_force_window_expires():
    clock = Clock()
    settings = Settings(brute_force_threshold=2, brute_force_window_seconds=30)
    guard = BehaviourGuard(settings, clock)
    request = build_parts(path="/login", method="POST", body="x=1", ip="198.51.100.7")
    guard.observe_request(request)
    clock.advance(40)
    guard.observe_request(request)
    assert guard.brute_force.count("198.51.100.7") == 1


def test_brute_force_ignores_get_requests():
    clock = Clock()
    settings = Settings(brute_force_threshold=1, brute_force_window_seconds=60)
    guard = BehaviourGuard(settings, clock)
    request = build_parts(path="/login", method="GET", ip="198.51.100.7")
    assert guard.observe_request(request) == []


def test_brute_force_ignores_other_paths():
    clock = Clock()
    settings = Settings(brute_force_threshold=1, brute_force_window_seconds=60)
    guard = BehaviourGuard(settings, clock)
    request = build_parts(path="/search", method="POST", body="q=x", ip="198.51.100.7")
    assert guard.observe_request(request) == []


def test_request_flood_triggers():
    clock = Clock()
    settings = Settings(flood_threshold=4, flood_window_seconds=10)
    guard = BehaviourGuard(settings, clock)
    request = build_parts(path="/", ip="198.51.100.9")
    results = [guard.observe_request(request) for _ in range(4)]
    assert results[0] == [] and results[2] == []
    assert [match.rule_id for match in results[3]] == ["request-flood"]


def test_notfound_burst_triggers():
    clock = Clock()
    settings = Settings(notfound_threshold=3, notfound_window_seconds=60)
    guard = BehaviourGuard(settings, clock)
    request = build_parts(path="/missing", ip="198.51.100.11")
    assert guard.observe_response(request, 404) == []
    assert guard.observe_response(request, 404) == []
    assert [match.rule_id for match in guard.observe_response(request, 404)] == ["notfound-burst"]


def test_notfound_ignores_other_statuses():
    clock = Clock()
    settings = Settings(notfound_threshold=1, notfound_window_seconds=60)
    guard = BehaviourGuard(settings, clock)
    request = build_parts(path="/", ip="198.51.100.11")
    assert guard.observe_response(request, 200) == []


def test_window_prune_drops_old_hits():
    clock = Clock()
    window = SlidingWindow(5, 10, clock)
    window.hit("a")
    window.hit("b")
    clock.advance(20)
    window.prune()
    assert window.count("a") == 0
    assert window.count("b") == 0

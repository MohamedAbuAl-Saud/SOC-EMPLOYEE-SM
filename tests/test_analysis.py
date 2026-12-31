# SOC-EMPLOYEE-SM
# © 2026 Mohamed Abu Al-Saud Izzat. All rights reserved. @A_Y_TR
import time
from types import SimpleNamespace

import pytest

from soc_employee_sm.analysis import Analyst
from soc_employee_sm.config import Settings
from soc_employee_sm.events import attack_event
from soc_employee_sm.detector import Match
from conftest import build_parts


class Clock:
    def __init__(self):
        self.now = 100.0

    def __call__(self):
        return self.now


class FakeClient:
    def __init__(self, text="The client attempted SQL injection. It is high risk. Review the query builder.", delay=0.0, error=None):
        self.calls = 0
        self.text = text
        self.delay = delay
        self.error = error
        self.models = SimpleNamespace(generate_content=self.generate_content)

    def generate_content(self, model, contents, config=None):
        self.calls += 1
        if self.delay:
            time.sleep(self.delay)
        if self.error:
            raise self.error
        return SimpleNamespace(text=self.text)


def make_event(rule_id="sqli-union-select", snippet="q=1 UNION SELECT 1"):
    parts = build_parts(path="/search", query="q=1 UNION SELECT 1")
    match = Match(rule_id, "UNION SELECT in a parameter", "sqli", "high", "query", snippet)
    return attack_event(match, parts, "logged")


def settings(**overrides):
    options = dict(ai_enabled=True, gemini_api_key="AIza-test-key-123456", ai_timeout_seconds=2, ai_max_calls_per_hour=10)
    options.update(overrides)
    return Settings(**options)


def test_missing_key_degrades_cleanly():
    analyst = Analyst(settings(gemini_api_key=""))
    assert analyst.available() is False
    assert "GEMINI_API_KEY" in analyst.status()["reason"]
    assert analyst.analyse(make_event(), "none") is None


def test_disabled_flag_degrades_cleanly():
    analyst = Analyst(settings(ai_enabled=False))
    assert analyst.available() is False
    assert "switched off" in analyst.status()["reason"]


def test_analysis_is_cached():
    client = FakeClient()
    analyst = Analyst(settings(), client=client)
    first = analyst.analyse(make_event(), "none")
    second = analyst.analyse(make_event(), "none")
    assert first == second
    assert client.calls == 1
    assert analyst.status()["cached"] == 1


def test_hourly_cap_blocks_extra_calls():
    client = FakeClient()
    clock = Clock()
    analyst = Analyst(settings(ai_max_calls_per_hour=1), client=client, clock=clock)
    assert analyst.analyse(make_event(), "none")
    assert analyst.analyse(make_event(rule_id="xss-script-tag", snippet="<script>"), "none") is None
    assert client.calls == 1


def test_quota_error_degrades_cleanly():
    client = FakeClient(error=RuntimeError("429 RESOURCE_EXHAUSTED quota"))
    analyst = Analyst(settings(), client=client)
    assert analyst.analyse(make_event(), "none") is None
    assert analyst.status()["failures"] == 1


def test_timeout_returns_fast():
    client = FakeClient(delay=1.0)
    analyst = Analyst(settings(ai_timeout_seconds=0.2), client=client)
    started = time.time()
    assert analyst.analyse(make_event(), "none") is None
    assert time.time() - started < 0.8


def test_secret_is_redacted():
    client = FakeClient(text="The key AIzaSyFAKEKEY1234567890 leaked")
    analyst = Analyst(settings(), client=client)
    result = analyst.analyse(make_event(), "none")
    assert "AIzaSyFAKEKEY" not in result
    assert "[redacted]" in result


def test_empty_response_is_ignored():
    client = FakeClient(text="   ")
    analyst = Analyst(settings(), client=client)
    assert analyst.analyse(make_event(), "none") is None


def test_prompt_carries_context():
    captured = {}

    class Recorder(FakeClient):
        def generate_content(self, model, contents, config=None):
            captured["prompt"] = contents
            return SimpleNamespace(text="Analysis text.")

    analyst = Analyst(settings(), client=Recorder())
    analyst.analyse(make_event(), "UNION SELECT x3 (/search)")
    assert "sqli-union-select" in captured["prompt"]
    assert "UNION SELECT x3" in captured["prompt"]
    assert "English" in captured["prompt"]

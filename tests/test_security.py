import time

import pytest

from soc_employee_sm import rulebook, safe_regex
from soc_employee_sm.app import create_app
from soc_employee_sm.config import Settings
from soc_employee_sm.notifier import FakeTransport
from soc_employee_sm.rules import load_rules
from soc_employee_sm.storage import Store
from conftest import ROOT


@pytest.fixture
def app(tmp_path):
    settings = Settings(
        database_path=str(tmp_path / "events.db"),
        rules_dir=str(ROOT / "rules"),
        dashboard_password="test-password",
        secret_key="test-secret",
        ai_enabled=False,
        geoip_enabled=False,
        digest_enabled=False,
        upstream_url="http://127.0.0.1:9",
        max_header_count=20,
        max_header_bytes=4000,
    )
    store = Store(settings.database_path)
    application = create_app(settings, store=store, transport=FakeTransport())
    application.config["TESTING"] = True
    return application, store


def signed_in(application):
    client = application.test_client()
    client.post("/_monitor/login", data={"password": "test-password"})
    return client


def test_every_shipped_rule_passes_the_safety_check():
    for rule in load_rules(ROOT / "rules"):
        if rule.pattern is not None:
            assert safe_regex.risky(rule.pattern.pattern) == "", rule.id


@pytest.mark.parametrize("pattern", ["(a+)+$", "(.*)*x", "(\\w+)*@", "(a{2,})+", "([a-z]+)*"])
def test_catastrophic_shapes_are_detected(pattern):
    assert safe_regex.risky(pattern)


@pytest.mark.parametrize("pattern", ["abc", "(ab|cd)+", "(?:x+){0,4}", "[a-z]+", "(?i)/vendor/(?:a|b)"])
def test_normal_patterns_pass(pattern):
    assert safe_regex.risky(pattern) == ""


def test_a_risky_pattern_cannot_be_saved_from_the_editor(tmp_path):
    folder = tmp_path / "rules"
    folder.mkdir()
    values = {
        "id": "custom-redos",
        "name": "Pathological",
        "category": "probe",
        "severity": "high",
        "technique": "",
        "targets": ["path"],
        "pattern": "(a+)+$",
        "structural": "",
        "decode": True,
        "description": "",
    }
    errors = rulebook.validate(values, folder)
    assert any("stall" in error for error in errors)


def test_matching_is_bounded_for_a_huge_input():
    rules = load_rules(ROOT / "rules")
    from soc_employee_sm.detector import Detector
    from soc_employee_sm.payload import RequestParts

    detector = Detector(rules, Settings())
    parts = RequestParts(method="GET", path="/", query="a" * 500000, body="", cookie="", user_agent="Mozilla/5.0", header="", content_length=0, client_ip="198.51.100.23")
    started = time.time()
    detector.inspect(parts)
    assert time.time() - started < 1.0


def test_too_many_headers_are_refused(app):
    application, _ = app
    client = application.test_client()
    headers = {"X-Test-%d" % index: "value" for index in range(40)}
    response = client.get("/", headers=headers)
    assert response.status_code == 431


def test_oversized_headers_are_refused(app):
    application, _ = app
    client = application.test_client()
    response = client.get("/", headers={"X-Big": "v" * 6000})
    assert response.status_code == 431


def test_one_overlong_header_is_refused(app):
    application, _ = app
    client = application.test_client()
    response = client.get("/", headers={"X-Long": "v" * 9000})
    assert response.status_code == 431


def test_length_and_encoding_together_are_refused(app):
    application, _ = app
    client = application.test_client()
    response = client.post("/", data=b"a=1", headers={"Transfer-Encoding": "chunked", "Content-Length": "3"})
    assert response.status_code == 400
    assert b"smuggling" in response.data


def test_the_health_endpoint_still_works_after_a_rejected_request(app):
    application, _ = app
    client = application.test_client()
    client.get("/", headers={"X-Test-%d" % index: "v" for index in range(40)})
    assert client.get("/_monitor/health").status_code == 200


def test_admin_posts_need_a_csrf_token(app):
    application, _ = app
    client = application.test_client()
    client.post("/_monitor/login", data={"password": "test-password"})
    response = client.post("/_monitor/admin/settings", data={"csrf": "", "mode": "alert"})
    assert response.status_code == 400


def test_an_admin_post_with_the_token_is_accepted(app):
    application, _ = app
    client = application.test_client()
    client.post("/_monitor/login", data={"password": "test-password"})
    with client.session_transaction() as session:
        token = session["csrf"]
    response = client.post("/_monitor/admin/settings", data={"csrf": token, "mode": "alert", "alert_min_severity": "high", "upstream_url": "https://site.example"}, follow_redirects=True)
    assert response.status_code == 200


def _probe_ip(application, store, peer, forwarded):
    client = application.test_client()
    response = client.get("/.env", headers={"User-Agent": "curl/8", "X-Forwarded-For": forwarded}, environ_base={"REMOTE_ADDR": peer})
    assert response.status_code in (200, 502)
    rows, _total = store.search(rule_id="probe-env-file", hours=1, limit=1)
    assert rows, "the probe rule recorded nothing"
    return rows[0]["ip"]


def test_forwarded_for_is_ignored_from_a_public_peer(app):
    application, store = app
    assert _probe_ip(application, store, "8.8.8.8", "10.0.0.5") == "8.8.8.8"


def test_forwarded_for_is_ignored_from_a_documentation_range_peer(app):
    application, store = app
    assert _probe_ip(application, store, "198.51.100.99", "10.0.0.5") == "198.51.100.99"


def test_forwarded_for_is_honoured_from_a_local_proxy(app):
    application, store = app
    assert _probe_ip(application, store, "127.0.0.1", "203.0.113.77") == "203.0.113.77"


def test_changing_an_incident_state_needs_a_csrf_token(app):
    application, _ = app
    client = application.test_client()
    client.post("/_monitor/login", data={"password": "test-password"})
    response = client.post("/_monitor/incident/1/state", data={"csrf": "wrong-token", "state": "handled"})
    assert response.status_code == 400


def test_the_session_cookie_is_hardened(app):
    application, _ = app
    assert application.config["SESSION_COOKIE_HTTPONLY"] is True
    assert application.config["SESSION_COOKIE_SAMESITE"] == "Lax"


def test_every_admin_route_requires_the_owner(app):
    application, store = app
    from soc_employee_sm.accounts import hash_password

    store.create_account("watcher", hash_password("watch-password"), "analyst")
    client = application.test_client()
    client.post("/_monitor/login", data={"password": "watch-password"})
    for path in ("/_monitor/admin/", "/_monitor/admin/accounts", "/_monitor/admin/rules", "/_monitor/admin/settings", "/_monitor/admin/blocks", "/_monitor/admin/audit", "/_monitor/admin/status", "/_monitor/admin/alerts", "/_monitor/admin/rules/edit"):
        assert client.get(path).status_code == 403, path


def test_an_unauthenticated_visitor_cannot_reach_any_admin_route(app):
    application, _ = app
    client = application.test_client()
    for path in ("/_monitor/admin/accounts", "/_monitor/admin/settings", "/_monitor/admin/rules/edit"):
        response = client.get(path)
        assert response.status_code == 302
        assert "/_monitor/login" in response.headers["Location"]

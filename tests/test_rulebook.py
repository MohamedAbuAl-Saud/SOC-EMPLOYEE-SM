import json

import pytest

from soc_employee_sm import rulebook
from soc_employee_sm.app import create_app
from soc_employee_sm.config import Settings
from soc_employee_sm.notifier import FakeTransport
from soc_employee_sm.rules import load_rules
from soc_employee_sm.storage import Store
from conftest import ROOT


def values(**overrides):
    base = {
        "id": "custom-secret-area",
        "name": "Request for the private area",
        "category": "probe",
        "severity": "high",
        "technique": "T1083",
        "targets": ["path"],
        "pattern": "(?i)/private-area",
        "structural": "",
        "decode": True,
        "description": "Someone asked for a path that is not linked anywhere.",
    }
    base.update(overrides)
    return base


@pytest.fixture
def rules_dir(tmp_path):
    folder = tmp_path / "rules"
    folder.mkdir()
    for source in (ROOT / "rules").glob("*.json"):
        (folder / source.name).write_text(source.read_text(encoding="utf-8"), encoding="utf-8")
    return folder


def test_a_valid_rule_has_no_errors(rules_dir):
    assert rulebook.validate(values(), rules_dir) == []


def test_a_broken_pattern_is_refused(rules_dir):
    errors = rulebook.validate(values(pattern="(unclosed"), rules_dir)
    assert any("regular expression" in error for error in errors)


def test_an_unknown_technique_is_refused(rules_dir):
    errors = rulebook.validate(values(technique="T9999"), rules_dir)
    assert any("ATT&CK" in error for error in errors)


def test_a_shipped_id_cannot_be_reused(rules_dir):
    errors = rulebook.validate(values(id="sqli-union-select"), rules_dir)
    assert any("already exists" in error for error in errors)


def test_the_id_format_is_enforced(rules_dir):
    for bad in ("Bad", "x", "with space", "9start", "with/slash"):
        assert rulebook.validate(values(id=bad), rules_dir), bad


def test_saving_writes_the_same_format_as_the_shipped_rules(rules_dir):
    rulebook.save(rules_dir, values())
    written = json.loads((rules_dir / "custom-custom-secret-area.json").read_text())
    assert written["category"] == "probe"
    assert written["rules"][0]["id"] == "custom-secret-area"
    assert written["rules"][0]["technique"] == "T1083"
    assert written["targets"] == ["path"]
    loaded = load_rules(rules_dir)
    assert "custom-secret-area" in {rule.id for rule in loaded}


def test_a_structural_rule_needs_no_pattern(rules_dir):
    assert rulebook.validate(values(pattern="", structural="null_byte"), rules_dir) == []
    assert rulebook.validate(values(pattern="", structural="not-a-check"), rules_dir)


def test_deleting_only_touches_custom_rules(rules_dir):
    rulebook.save(rules_dir, values())
    assert rulebook.remove(rules_dir, "custom-secret-area") is True
    with pytest.raises(ValueError):
        rulebook.remove(rules_dir, "sqli-union-select")


def test_preview_reports_a_match(rules_dir):
    from soc_employee_sm.rules import build_one

    rule = build_one(rulebook.document(values()))
    settings = Settings(rules_dir=str(rules_dir), ai_enabled=False, geoip_enabled=False)
    outcome = rulebook.preview(rule, settings, {"method": "GET", "path": "/private-area", "query": ""})
    assert outcome["matched"] is True
    assert outcome["target"] == "path"
    assert "/private-area" in outcome["snippet"]
    miss = rulebook.preview(rule, settings, {"method": "GET", "path": "/about", "query": ""})
    assert miss["matched"] is False


@pytest.fixture
def app(tmp_path, rules_dir):
    settings = Settings(
        database_path=str(tmp_path / "events.db"),
        rules_dir=str(rules_dir),
        dashboard_password="test-password",
        secret_key="test-secret",
        ai_enabled=False,
        geoip_enabled=False,
        digest_enabled=False,
        upstream_url="http://127.0.0.1:9",
    )
    store = Store(settings.database_path)
    application = create_app(settings, store=store, transport=FakeTransport())
    application.config["TESTING"] = True
    return application, store



def signed_in(application):
    client = application.test_client()
    client.post("/_monitor/login", data={"password": "test-password"})
    return client


def test_the_editor_page_loads(app):
    application, _ = app
    page = signed_in(application).get("/_monitor/admin/rules/edit")
    assert page.status_code == 200
    assert b"New detection rule" in page.data
    assert b"Test it before saving" in page.data


def test_creating_a_rule_from_the_console_makes_it_live_and_audits(app):
    application, store = app
    client = signed_in(application)
    response = client.post("/_monitor/admin/rules/save", data={
        "id": "custom-secret-area",
        "name": "Request for the private area",
        "category": "probe",
        "severity": "high",
        "technique": "T1083",
        "targets": ["path"],
        "pattern": "(?i)/private-area",
        "decode": "1",
        "description": "Path that is not linked anywhere.",
    }, follow_redirects=True)
    assert response.status_code == 200
    context = application.extensions["soc_employee_sm"]
    assert "custom-secret-area" in context.rules
    assert context.detector.active_rules()
    assert any(entry["action"] == "rule.create" for entry in store.audit_entries(limit=10))


def test_a_broken_rule_is_not_saved(app):
    application, store = app
    client = signed_in(application)
    response = client.post("/_monitor/admin/rules/save", data={
        "id": "custom-broken",
        "name": "Broken",
        "category": "probe",
        "severity": "high",
        "targets": ["path"],
        "pattern": "(unclosed",
    })
    assert response.status_code == 400
    assert b"regular expression" in response.data
    assert "custom-broken" not in application.extensions["soc_employee_sm"].rules


def test_the_preview_endpoint_answers_json(app):
    application, _ = app
    client = signed_in(application)
    response = client.post("/_monitor/admin/rules/preview", data={
        "id": "custom-preview",
        "name": "Preview rule",
        "category": "probe",
        "severity": "medium",
        "targets": ["path"],
        "pattern": "(?i)/secret",
        "sample_path": "/secret",
    })
    payload = response.get_json()
    assert payload["ok"] is True
    assert payload["matched"] is True


def test_deleting_a_custom_rule_from_the_console(app, rules_dir):
    application, store = app
    client = signed_in(application)
    rulebook.save(rules_dir, values())
    from soc_employee_sm.rules import reload

    reload(application.extensions["soc_employee_sm"])
    client.post("/_monitor/admin/rules/delete", data={"rule_id": "custom-secret-area"}, follow_redirects=True)
    assert "custom-secret-area" not in application.extensions["soc_employee_sm"].rules
    assert any(entry["action"] == "rule.delete" for entry in store.audit_entries(limit=10))


def test_a_shipped_rule_cannot_be_deleted(app):
    application, store = app
    client = signed_in(application)
    client.post("/_monitor/admin/rules/delete", data={"rule_id": "sqli-union-select"}, follow_redirects=True)
    assert "sqli-union-select" in application.extensions["soc_employee_sm"].rules


def test_an_analyst_cannot_edit_rules(app):
    application, store = app
    from soc_employee_sm.accounts import hash_password

    store.create_account("watcher", hash_password("watch-password"), "analyst")
    client = application.test_client()
    client.post("/_monitor/login", data={"password": "watch-password"})
    assert client.get("/_monitor/admin/rules/edit").status_code == 403
    assert client.post("/_monitor/admin/rules/save", data={"id": "custom-x"}).status_code == 403

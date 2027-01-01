# SOC-EMPLOYEE-SM
# © 2026 Mohamed Abu Al-Saud Izzat. All rights reserved. @A_Y_TR
import pathlib
from dataclasses import replace

import pytest

from soc_employee_sm import settings_registry, setup
from soc_employee_sm.app import create_app
from soc_employee_sm.config import Settings, load_settings
from soc_employee_sm.events import Event
from soc_employee_sm.notifier import FakeTransport
from soc_employee_sm.storage import Store
from soc_employee_sm.throttle import AlertThrottle
from conftest import ROOT

TOKEN = "123456789:" + "AAH" + "a" * 32
CHAT = "123456789"
KEY = "AIzaTESTKEY1234567890abcdefg"
OLD = "2020-01-01 00:00:00"


def scripted(answers, passwords=(), port_is_default=True):
    queue = list(answers)
    secret_queue = list(passwords)

    def ask(question, default):
        return queue.pop(0)

    def ask_password(question, current):
        return secret_queue.pop(0)

    def confirm(question, default):
        return port_is_default

    return ask, ask_password, confirm


def full_answers():
    return [
        "https://site.example",
        CHAT,
        "/soc-console",
        "20",
        "60",
        "",
        "30",
        "Africa/Cairo",
    ]


def full_passwords(admin="admin-password-12345"):
    return [TOKEN, KEY, "console-password-1", admin]


def test_needs_setup_until_the_file_has_a_site_and_a_port(tmp_path):
    env = tmp_path / ".env"
    assert setup.needs_setup(env) is True
    env.write_text("UPSTREAM_URL=https://site.example\n", encoding="utf-8")
    assert setup.needs_setup(env) is True
    env.write_text("UPSTREAM_URL=https://site.example\nLISTEN_PORT=8080\n", encoding="utf-8")
    assert setup.needs_setup(env) is False


def test_the_wizard_saves_the_typed_values_and_generates_nothing_secret(tmp_path):
    env = tmp_path / ".env"
    ask, ask_password, confirm = scripted(full_answers(), full_passwords())
    setup.run_wizard(str(env), ask=ask, ask_password=ask_password, confirm=confirm, out=lambda line: None)
    values = setup.read_env(env)
    assert values["UPSTREAM_URL"] == "https://site.example"
    assert values["LISTEN_PORT"] == "8080"
    assert values["TELEGRAM_BOT_TOKEN"] == TOKEN
    assert values["TELEGRAM_CHAT_ID"] == CHAT
    assert values["GEMINI_API_KEY"] == KEY
    assert values["DASHBOARD_PATH"] == "/soc-console"
    assert values["DASHBOARD_PASSWORD"] == "console-password-1"
    assert values["ADMIN_PASSWORD"] == "admin-password-12345"
    assert values["TELEGRAM_ENABLED"] == "true"
    assert values["ALERT_MAX_PER_HOUR"] == "20"
    assert values["RULE_COOLDOWN_SECONDS"] == "60"
    assert values["LOG_RETENTION_DAYS"] == "30"
    assert values["TIMEZONE"] == "Africa/Cairo"
    assert values["SECRET_KEY"] not in ("", "change-this-to-a-long-random-string")
    assert env.stat().st_mode & 0o777 == 0o600


def test_a_wrong_answer_is_refused_and_asked_again(tmp_path):
    env = tmp_path / ".env"
    answers = ["not-a-url"] + full_answers()
    ask, ask_password, confirm = scripted(answers, full_passwords())
    setup.run_wizard(str(env), ask=ask, ask_password=ask_password, confirm=confirm, out=lambda line: None)
    assert setup.read_env(env)["UPSTREAM_URL"] == "https://site.example"


def test_the_port_question_can_take_another_port(tmp_path):
    env = tmp_path / ".env"
    answers = ["https://site.example", "9090", CHAT, "/soc-console", "20", "60", "", "30", "Africa/Cairo"]
    ask, ask_password, confirm = scripted(answers, full_passwords(), port_is_default=False)
    setup.run_wizard(str(env), ask=ask, ask_password=ask_password, confirm=confirm, out=lambda line: None)
    assert setup.read_env(env)["LISTEN_PORT"] == "9090"


def test_the_wizard_keeps_what_is_already_in_the_file(tmp_path):
    env = tmp_path / ".env"
    env.write_text("UPSTREAM_URL=https://old.example\nLISTEN_PORT=8080\nADMIN_PASSWORD=admin-password-12345\n", encoding="utf-8")
    ask, ask_password, confirm = scripted(full_answers(), [TOKEN, KEY, "console-password-1", ""])
    setup.run_wizard(str(env), ask=ask, ask_password=ask_password, confirm=confirm, out=lambda line: None)
    assert setup.read_env(env)["ADMIN_PASSWORD"] == "admin-password-12345"


@pytest.mark.parametrize(
    "name,value,message",
    [
        ("upstream_url", "site.example", "http:// or https://"),
        ("upstream_url", "", "required"),
        ("port", "0", "between 1 and 65535"),
        ("port", "70000", "between 1 and 65535"),
        ("dashboard_path", "/admin", "reserved"),
        ("dashboard_path", "/a", "3 to 40"),
        ("admin_password", "short", "at least 12"),
        ("telegram_bot_token", "12345", "BotFather"),
        ("telegram_chat_id", "hello", "chat id"),
        ("gemini_api_key", "AIza", "Gemini key"),
        ("alert_max_per_hour", "0", "between 1"),
        ("rule_cooldown_seconds", "-1", "between 0"),
        ("log_retention_days", "9999", "between 0 and 3650"),
        ("exempt_ips", "10.0.0.0/33", "not an IP address"),
        ("timezone", "Cairo", "IANA"),
    ],
)
def test_every_value_is_checked(name, value, message):
    with pytest.raises(ValueError) as problem:
        setup.check(name, value)
    assert message in str(problem.value)


def test_good_values_are_accepted_and_normalised():
    assert setup.check("upstream_url", "https://site.example/") == "https://site.example"
    assert setup.check("port", " 8080 ") == "8080"
    assert setup.check("dashboard_path", "soc-console") == "/soc-console"
    assert setup.check("exempt_ips", "203.0.113.4, 10.0.0.0/8") == "203.0.113.4/32,10.0.0.0/8"
    assert setup.check("timezone", "Africa/Cairo") == "Africa/Cairo"
    assert setup.check("telegram_bot_token", "") == ""


def test_secrets_are_masked_after_four_characters():
    assert setup.mask("123456789:AAHsecret", "telegram_bot_token") == "1234" + "*" * 15
    assert setup.mask("AIzaTESTKEY1234567890", "gemini_api_key").startswith("AIza")
    assert "*" in setup.mask("admin-password-12345", "admin_password")
    assert "password" not in setup.mask("admin-password-12345", "admin_password")
    assert setup.mask("", "admin_password") == "not set"
    assert setup.mask("https://site.example", "upstream_url") == "https://site.example"


def test_the_internal_keys_are_generated_but_never_the_admin_password(tmp_path):
    env = tmp_path / ".env"
    env.write_text("UPSTREAM_URL=https://site.example\nLISTEN_PORT=8080\n", encoding="utf-8")
    generated = setup.ensure_secrets(str(env))
    assert "SECRET_KEY" in generated
    assert "SITE_KEY" in generated
    assert "ADMIN_PASSWORD" not in generated
    assert "ADMIN_PASSWORD" not in setup.read_env(env)

def test_the_token_and_the_key_are_typed_without_echo(tmp_path):
    env = tmp_path / ".env"
    hidden = []
    answers = list(full_answers())
    passwords = list(full_passwords())

    def ask(question, default):
        return answers.pop(0)

    def ask_password(question, current):
        hidden.append(question)
        return passwords.pop(0)

    def confirm(question, default):
        return True

    setup.run_wizard(str(env), ask=ask, ask_password=ask_password, confirm=confirm, out=lambda line: None)
    values = setup.read_env(env)
    assert values["TELEGRAM_BOT_TOKEN"] == TOKEN
    assert values["GEMINI_API_KEY"] == KEY
    assert any("bot token" in question for question in hidden)
    assert any("Gemini" in question for question in hidden)


def test_enter_generates_the_admin_password_and_shows_it_once(tmp_path):
    env = tmp_path / ".env"
    lines = []
    ask, ask_password, confirm = scripted(full_answers(), full_passwords(admin=""))
    setup.run_wizard(str(env), ask=ask, ask_password=ask_password, confirm=confirm, out=lines.append)
    value = setup.read_env(env)["ADMIN_PASSWORD"]
    assert len(value) >= 12
    assert " " not in value
    assert any(value in line for line in lines)


def test_a_short_admin_password_is_refused_and_asked_again(tmp_path):
    env = tmp_path / ".env"
    ask, ask_password, confirm = scripted(full_answers(), [TOKEN, KEY, "console-password-1", "short", "admin-password-12345"])
    setup.run_wizard(str(env), ask=ask, ask_password=ask_password, confirm=confirm, out=lambda line: None)
    assert setup.read_env(env)["ADMIN_PASSWORD"] == "admin-password-12345"


def test_writing_a_value_keeps_the_rest_of_the_file(tmp_path):
    env = tmp_path / ".env"
    env.write_text("# a comment\nSETTINGS_VERSION=1\nUPSTREAM_URL=https://old.example\n", encoding="utf-8")
    setup.write_values(env, {"UPSTREAM_URL": "https://new.example", "ADMIN_PASSWORD": "admin-password-12345"})
    text = env.read_text(encoding="utf-8")
    assert "# a comment" in text
    assert "UPSTREAM_URL=https://new.example" in text
    assert "ADMIN_PASSWORD=admin-password-12345" in text
    assert text.count("UPSTREAM_URL=") == 1


def test_a_changed_port_is_reported_as_needing_a_restart():
    startup = Settings(port=8080, dashboard_path="/_monitor")
    current = Settings(port=9090, dashboard_path="/_monitor")
    assert setup.restart_pending(current, startup.__dict__) == ["LISTEN_PORT"]
    assert setup.restart_pending(startup, startup.__dict__) == []


def test_every_connection_field_exists_on_settings():
    for name in settings_registry.ENV_NAMES:
        assert hasattr(Settings(), name), name


def build(tmp_path, **extra):
    env = tmp_path / ".env"
    env.write_text("UPSTREAM_URL=http://127.0.0.1:9\nLISTEN_PORT=8080\n", encoding="utf-8")
    settings = Settings(
        database_path=str(tmp_path / "events.db"),
        rules_dir=str(ROOT / "rules"),
        dashboard_password="test-password",
        secret_key="test-secret",
        admin_password="admin-password-12345",
        ai_enabled=False,
        geoip_enabled=False,
        digest_enabled=False,
        upstream_url="http://127.0.0.1:9",
        **extra,
    )
    store = Store(settings.database_path)
    app = create_app(settings, store=store, transport=FakeTransport(), env_path=str(env))
    app.config["TESTING"] = True
    return app, store, env


def signed_in(application):
    client = application.test_client()
    client.post("/_monitor/login", data={"password": "test-password"})
    return client


@pytest.mark.admin_gate
def test_the_admin_section_is_closed_until_the_admin_password_is_entered(tmp_path):
    app, store, _env = build(tmp_path)
    client = signed_in(app)
    page = client.get("/_monitor/admin/settings")
    assert page.status_code == 302
    assert "/admin/unlock" in page.headers["Location"]
    wrong = client.post("/_monitor/admin/unlock", data={"admin_password": "nope"})
    assert b"not the admin password" in wrong.data
    assert client.get("/_monitor/admin/settings").status_code == 302
    right = client.post("/_monitor/admin/unlock", data={"admin_password": "admin-password-12345"}, follow_redirects=True)
    assert right.status_code == 200
    assert b"Settings" in right.data
    assert client.get("/_monitor/admin/status").status_code == 200
    actions = [entry["action"] for entry in store.audit_entries(limit=10)]
    assert "admin.unlock.failed" in actions
    assert "admin.unlock" in actions


@pytest.mark.admin_gate
def test_five_wrong_admin_passwords_end_the_session(tmp_path):
    app, _store, _env = build(tmp_path)
    client = signed_in(app)
    for _attempt in range(5):
        client.post("/_monitor/admin/unlock", data={"admin_password": "nope"})
    assert client.get("/_monitor/admin/settings").status_code == 302
    assert "/login" in client.get("/_monitor/admin/settings").headers["Location"]


def test_a_connection_value_from_the_page_is_written_to_env_and_applied(tmp_path):
    app, _store, env = build(tmp_path)
    client = signed_in(app)
    response = client.post("/_monitor/admin/settings", data={"upstream_url": "https://site.example"}, follow_redirects=True)
    assert response.status_code == 200
    context = app.extensions["soc_employee_sm"]
    assert context.settings.upstream_url == "https://site.example"
    assert "UPSTREAM_URL=https://site.example" in env.read_text(encoding="utf-8")


def test_a_changed_port_is_saved_and_the_page_asks_for_a_restart(tmp_path):
    app, _store, env = build(tmp_path)
    client = signed_in(app)
    response = client.post("/_monitor/admin/settings", data={"port": "9090"}, follow_redirects=True)
    assert b"Restart the monitor for LISTEN_PORT" in response.data
    assert "LISTEN_PORT=9090" in env.read_text(encoding="utf-8")
    assert app.extensions["soc_employee_sm"].settings.port == 9090


def test_a_bad_connection_value_changes_nothing(tmp_path):
    app, _store, env = build(tmp_path)
    client = signed_in(app)
    response = client.post("/_monitor/admin/settings", data={"upstream_url": "site.example"})
    assert b"http:// or https://" in response.data
    assert "UPSTREAM_URL=http://127.0.0.1:9" in env.read_text(encoding="utf-8")


def test_the_admin_password_can_be_changed_from_the_page(tmp_path):
    app, _store, env = build(tmp_path)
    client = signed_in(app)
    response = client.post(
        "/_monitor/admin/settings",
        data={"admin_password": "another-admin-password"},
        follow_redirects=True,
    )
    assert response.status_code == 200
    assert "ADMIN_PASSWORD=another-admin-password" in env.read_text(encoding="utf-8")
    assert app.extensions["soc_employee_sm"].settings.admin_password == "another-admin-password"
    assert client.get("/_monitor/admin/settings").status_code == 200


def test_an_exempt_address_is_never_inspected(tmp_path):
    app, store, _env = build(tmp_path, exempt_ips="203.0.113.9")
    client = app.test_client()
    client.get("/?id=1%27%20OR%20%271%27%3D%271", environ_overrides={"REMOTE_ADDR": "203.0.113.9"})
    assert store.search(kind="attack", hours=24)[1] == 0


def test_the_hourly_ceiling_stops_a_flood():
    now = [1000.0]
    throttle = AlertThrottle(0, clock=lambda: now[0], max_per_hour=2)
    assert throttle.allow("rule-a")[0] is True
    assert throttle.allow("rule-b")[0] is True
    assert throttle.allow("rule-c")[0] is False
    now[0] += 3601
    assert throttle.allow("rule-c")[0] is True


def test_retention_prunes_closed_incidents_and_keeps_open_ones(tmp_path):
    store = Store(str(tmp_path / "events.db"))
    old_closed = Event(kind="attack", rule_id="sqli-union", rule_name="SQL injection", category="sqli", severity="high", action="logged", ip="203.0.113.4", method="GET", path="/", ts=OLD)
    old_open = Event(kind="attack", rule_id="xss-script", rule_name="Cross site scripting", category="xss", severity="medium", action="logged", ip="203.0.113.5", method="GET", path="/", ts=OLD)
    closed = store.add(old_closed)
    open_event = store.add(old_open)
    closed_incident, _ = store.attach_incident(replace(old_closed, id=closed), 30)
    open_incident, _ = store.attach_incident(replace(old_open, id=open_event), 30)
    store.set_incident(closed, closed_incident)
    store.set_incident(open_event, open_incident)
    store.set_incident_state(closed_incident, "handled")
    store.prune_retention(30)
    assert store.incident(closed_incident) is None
    assert store.incident(open_incident) is not None
    assert store.get(open_event) is not None


def test_the_settings_command_prints_every_value_with_secrets_masked(tmp_path, capsys):
    from soc_employee_sm import manage

    env = tmp_path / ".env"
    env.write_text(
        "UPSTREAM_URL=https://site.example\nLISTEN_PORT=8080\nADMIN_PASSWORD=admin-password-12345\n"
        "TELEGRAM_BOT_TOKEN=%s\nGEMINI_API_KEY=%s\n" % (TOKEN, KEY),
        encoding="utf-8",
    )
    manage.show_settings(str(tmp_path))
    printed = capsys.readouterr().out
    assert "upstream_url" in printed
    assert "https://site.example" in printed
    assert "admin_password" in printed
    assert "admin-password-12345" not in printed
    assert TOKEN not in printed
    assert KEY not in printed
    assert "1234" in printed


def test_the_settings_command_changes_one_value(tmp_path):
    from soc_employee_sm import manage

    env = tmp_path / ".env"
    env.write_text("UPSTREAM_URL=https://old.example\nLISTEN_PORT=8080\n", encoding="utf-8")
    manage.change_settings(str(tmp_path), ["UPSTREAM_URL=https://new.example"])
    assert "UPSTREAM_URL=https://new.example" in env.read_text(encoding="utf-8")
    assert load_settings(str(env)).upstream_url == "https://new.example"


def test_the_settings_command_refuses_a_value_it_cannot_validate(tmp_path):
    from soc_employee_sm import manage

    env = tmp_path / ".env"
    env.write_text("UPSTREAM_URL=https://old.example\nLISTEN_PORT=8080\n", encoding="utf-8")
    with pytest.raises(ValueError):
        manage.change_settings(str(tmp_path), ["UPSTREAM_URL=not-a-url"])
    assert "UPSTREAM_URL=https://old.example" in env.read_text(encoding="utf-8")


def test_the_settings_command_refuses_a_setting_that_is_not_connection_related(tmp_path):
    from soc_employee_sm import manage

    env = tmp_path / ".env"
    env.write_text("UPSTREAM_URL=https://old.example\nLISTEN_PORT=8080\n", encoding="utf-8")
    with pytest.raises(SystemExit):
        manage.change_settings(str(tmp_path), ["flood_threshold=5"])

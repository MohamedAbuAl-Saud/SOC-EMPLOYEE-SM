# SOC-EMPLOYEE-SM
# © 2026 Mohamed Abu Al-Saud Izzat. All rights reserved. @A_Y_TR
from types import SimpleNamespace

from soc_employee_sm.app import create_app
from soc_employee_sm.config import Settings
from soc_employee_sm.logwatch import LogWatcher
from soc_employee_sm.notifier import FakeTransport
from soc_employee_sm.rules import load_rules
from soc_employee_sm.detector import Detector
from soc_employee_sm.storage import Store
from conftest import ROOT


def build(tmp_path, access_lines=(), error_lines=(), auth_lines=()):
    access = tmp_path / "access.log"
    errors = tmp_path / "error.log"
    auth = tmp_path / "auth.log"
    access.write_text("\n".join(access_lines) + ("\n" if access_lines else ""), encoding="utf-8")
    errors.write_text("\n".join(error_lines) + ("\n" if error_lines else ""), encoding="utf-8")
    auth.write_text("\n".join(auth_lines) + ("\n" if auth_lines else ""), encoding="utf-8")
    settings = Settings(
        database_path=str(tmp_path / "events.db"),
        rules_dir=str(ROOT / "rules"),
        dashboard_password="owner-password",
        secret_key="x",
        ai_enabled=False,
        geoip_enabled=False,
        digest_enabled=False,
        upstream_url="http://127.0.0.1:9",
        log_watch_enabled=True,
        log_sources="%s,%s,%s" % (access, errors, auth),
    )
    store = Store(settings.database_path)
    app = create_app(settings, store=store, transport=FakeTransport())
    return app, store, app.extensions["soc_employee_sm"].logwatch


ACCESS_SQLI = '203.0.113.7 - - [31/Dec/2026:01:00:00 +0200] "GET /search?q=1%20UNION%20SELECT%20pass%20FROM%20users HTTP/1.1" 200 512 "-" "sqlmap/1.8.2"'
ACCESS_PROBE = '203.0.113.8 - - [31/Dec/2026:01:00:01 +0200] "GET /.env HTTP/1.1" 404 153 "-" "Mozilla/5.0"'
ACCESS_OK = '198.51.100.4 - - [31/Dec/2026:01:00:02 +0200] "GET /search?q=O\'Brien HTTP/1.1" 200 900 "-" "Mozilla/5.0"'
ACCESS_500 = '198.51.100.9 - - [31/Dec/2026:01:00:03 +0200] "GET /checkout HTTP/1.1" 500 120 "-" "Mozilla/5.0"'
AUTH_LINE = "Dec 31 01:00:04 server sshd[123]: Failed password for root from 203.0.113.50 port 4444 ssh2"
ERROR_LINE = '2026/12/31 01:00:05 [error] 42#42: *9 open() "/var/www/app/index.php" failed (2: No such file or directory), client: 198.51.100.7'


def test_access_log_attack_becomes_an_event(tmp_path):
    app, store, watcher = build(tmp_path, access_lines=[ACCESS_SQLI, ACCESS_OK])
    created = watcher.poll_once()
    rows, total = store.search(hours=1, limit=20)
    rules = {row["rule_id"] for row in rows}
    assert "sqli-union-select" in rules
    assert "scanner-sqlmap" not in rules
    assert total == 1
    assert created[0].ip == "203.0.113.7"


def test_benign_access_line_produces_nothing(tmp_path):
    app, store, watcher = build(tmp_path, access_lines=[ACCESS_OK])
    assert watcher.poll_once() == []
    assert store.search(hours=1, limit=10)[1] == 0


def test_probe_path_in_log_is_recorded(tmp_path):
    app, store, watcher = build(tmp_path, access_lines=[ACCESS_PROBE])
    watcher.poll_once()
    rows, _ = store.search(hours=1, limit=10)
    assert rows[0]["rule_id"] == "probe-env-file"


def test_server_error_in_access_log(tmp_path):
    app, store, watcher = build(tmp_path, access_lines=[ACCESS_500])
    watcher.poll_once()
    rows, _ = store.search(hours=1, limit=10)
    assert rows[0]["rule_id"] == "log-upstream-5xx"
    assert rows[0]["kind"] == "error"


def test_auth_failures_are_grouped_into_one_incident(tmp_path):
    app, store, watcher = build(tmp_path, auth_lines=[AUTH_LINE, AUTH_LINE, AUTH_LINE])
    watcher.poll_once()
    rows, total = store.search(hours=1, limit=10)
    assert total == 3
    incidents, _ = store.incidents(state="open", hours=1)
    assert incidents[0]["rule_id"] == "auth-failure"
    assert incidents[0]["count"] == 3


def test_error_log_line_is_recorded_with_client(tmp_path):
    app, store, watcher = build(tmp_path, error_lines=[ERROR_LINE])
    watcher.poll_once()
    rows, _ = store.search(hours=1, limit=10)
    assert rows[0]["rule_id"] == "server-log-error"
    assert rows[0]["ip"] == "198.51.100.7"


def test_offsets_prevent_duplicates(tmp_path):
    app, store, watcher = build(tmp_path, access_lines=[ACCESS_PROBE])
    watcher.poll_once()
    assert watcher.poll_once() == []
    assert store.search(hours=1, limit=10)[1] == 1


def test_missing_file_is_ignored(tmp_path):
    app, store, watcher = build(tmp_path)
    watcher.settings.update(log_sources=str(tmp_path / "nope.log"))
    assert watcher.poll_once() == []


def test_state_reports_counts(tmp_path):
    app, store, watcher = build(tmp_path, access_lines=[ACCESS_PROBE], auth_lines=[AUTH_LINE])
    watcher.poll_once()
    state = watcher.state()
    assert state["enabled"] is True
    assert state["processed"] == 2
    assert state["matched"] >= 1

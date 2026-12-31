# SOC-EMPLOYEE-SM
# © 2026 Mohamed Abu Al-Saud Izzat. All rights reserved. @A_Y_TR
import pytest

from soc_employee_sm import manage
from soc_employee_sm.accounts import hash_password, verify_password
from soc_employee_sm.app import create_app
from soc_employee_sm.config import Settings
from soc_employee_sm.notifier import FakeTransport
from soc_employee_sm.storage import Store
from conftest import ROOT


@pytest.fixture
def install(tmp_path):
    root = tmp_path / "install"
    (root / "data").mkdir(parents=True)
    env = "\n".join(
        [
            "UPSTREAM_URL=https://site.example",
            "LISTEN_PORT=8080",
            "DASHBOARD_PATH=/_monitor",
            "DASHBOARD_USERNAME=owner",
            "DASHBOARD_PASSWORD=first-password",
            "TELEGRAM_ENABLED=false",
            "ANALYST_ENABLED=true",
            "DATABASE_PATH=/data/events.db",
        ]
    )
    (root / ".env").write_text(env + "\n", encoding="utf-8")
    store = Store(str(root / "data" / "events.db"))
    store.create_account("owner", hash_password("first-password"), "owner")
    return root, store


def test_the_database_path_maps_the_container_volume(install):
    root, _ = install
    values = manage.read_env(root / ".env")
    assert manage.database_file(str(root), values) == root / "data" / "events.db"


def test_password_change_updates_the_account_and_the_env_file(install, capsys):
    root, store = install
    assert manage.change_password(str(root), "owner", "second-password") is True
    assert verify_password("second-password", store.account("owner")["password_hash"]) is True
    assert verify_password("first-password", store.account("owner")["password_hash"]) is False
    assert manage.read_env(root / ".env")["DASHBOARD_PASSWORD"] == "second-password"
    assert "account.password" in [row["action"] for row in store.audit_entries(limit=5)]
    assert "no restart needed" in capsys.readouterr().out


def test_a_short_password_is_refused(install):
    root, store = install
    with pytest.raises(SystemExit):
        manage.change_password(str(root), "owner", "short")
    assert verify_password("first-password", store.account("owner")["password_hash"]) is True


def test_the_new_password_works_at_the_next_sign_in(install):
    root, store = install
    manage.change_password(str(root), "owner", "second-password")
    settings = Settings(
        database_path=str(root / "data" / "events.db"),
        rules_dir=str(ROOT / "rules"),
        dashboard_password="first-password",
        secret_key="test-secret",
        ai_enabled=False,
        geoip_enabled=False,
        digest_enabled=False,
        upstream_url="http://127.0.0.1:9",
    )
    application = create_app(settings, store=store, transport=FakeTransport())
    application.config["TESTING"] = True
    client = application.test_client()
    assert client.post("/_monitor/login", data={"username": "owner", "password": "second-password"}).status_code == 302
    assert client.post("/_monitor/login", data={"username": "owner", "password": "first-password"}).status_code == 200


def test_an_unknown_account_is_refused(install):
    root, _ = install
    with pytest.raises(SystemExit):
        manage.change_password(str(root), "nobody", "second-password")


def test_a_missing_database_says_so(tmp_path):
    with pytest.raises(SystemExit) as error:
        manage.change_password(str(tmp_path), "owner", "second-password")
    assert "Start the monitor once" in str(error.value)


@pytest.mark.parametrize("value", ["my-console", "soc", "_monitor", "console2", "a.b-c_d"])
def test_valid_console_paths(value):
    assert manage.check_path(value) == "/" + value
    assert manage.check_path("/" + value) == "/" + value


@pytest.mark.parametrize("value", ["", "a/b", "admin", "static", "login", "ab", "bad path", "-dash", "x" * 41])
def test_invalid_console_paths(value):
    with pytest.raises(SystemExit):
        manage.check_path(value)


def test_path_change_rewrites_the_env_file(install, capsys):
    root, _ = install
    assert manage.change_path(str(root), "my-console") == "/my-console"
    values = manage.read_env(root / ".env")
    assert values["DASHBOARD_PATH"] == "/my-console"
    assert "http://127.0.0.1:8080/my-console" in capsys.readouterr().out


def test_status_lists_the_accounts_and_blocks(install, capsys):
    root, store = install
    store.add_block("45.83.12.9", "console request matched rule sqli-union", "console-guard", 2880)
    manage.status(str(root))
    output = capsys.readouterr().out
    assert "http://127.0.0.1:8080/_monitor" in output
    assert "owner (owner)" in output
    assert "45.83.12.9" in output


def test_unblock_lifts_one_address(install, capsys):
    root, store = install
    store.add_block("45.83.12.9", "console request matched rule sqli-union", "console-guard", 2880)
    assert manage.unblock(str(root), "45.83.12.9") is True
    assert store.active_blocks() == []
    assert "unblocked" in capsys.readouterr().out

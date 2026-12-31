# SOC-EMPLOYEE-SM
# © 2026 Mohamed Abu Al-Saud Izzat. All rights reserved. @A_Y_TR
import pathlib
import sys

import pytest

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from soc_employee_sm.config import Settings
from soc_employee_sm.detector import Detector
from soc_employee_sm.payload import RequestParts
from soc_employee_sm.rules import load_rules
from soc_employee_sm.storage import Store

BROWSER = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0 Safari/537.36"


@pytest.fixture(autouse=True)
def auto_csrf(monkeypatch):
    from flask.testing import FlaskClient

    original = FlaskClient.post

    def post(self, *args, **kwargs):
        data = kwargs.get("data")
        if isinstance(data, dict) and "csrf" not in data:
            try:
                with self.session_transaction() as session:
                    token = session.get("csrf", "")
            except Exception:
                token = ""
            if token:
                data["csrf"] = token
                kwargs["data"] = data
        return original(self, *args, **kwargs)

    monkeypatch.setattr(FlaskClient, "post", post)
    yield


@pytest.fixture(autouse=True)
def admin_access(request, monkeypatch):
    if request.node.get_closest_marker("admin_gate"):
        return
    from soc_employee_sm import admin

    monkeypatch.setattr(admin, "unlocked", lambda: True)


@pytest.fixture(scope="session")
def rule_list():
    return load_rules(ROOT / "rules")


@pytest.fixture
def settings(tmp_path):
    return Settings(
        database_path=str(tmp_path / "events.db"),
        rules_dir=str(ROOT / "rules"),
        dashboard_password="test-password",
        secret_key="test-secret",
        telegram_enabled=False,
        ai_enabled=False,
        geoip_enabled=False,
        digest_enabled=False,
        mode="alert",
        admin_password="test-admin-password",
    )


@pytest.fixture
def store(settings):
    return Store(settings.database_path)


@pytest.fixture
def detector(rule_list, settings):
    return Detector(rule_list, settings)


def build_parts(path="/", query="", body="", cookie="", user_agent=BROWSER, method="GET", ip="203.0.113.9", headers=""):
    return RequestParts(
        method=method,
        path=path,
        query=query,
        body=body,
        cookie=cookie,
        user_agent=user_agent,
        header=headers,
        content_length=len(body.encode("utf-8")),
        client_ip=ip,
    )


@pytest.fixture
def parts():
    return build_parts


def hits(detector, request_parts):
    return {match.rule_id for match in detector.inspect(request_parts)}

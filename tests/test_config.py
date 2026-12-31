# SOC-EMPLOYEE-SM
# © 2026 Mohamed Abu Al-Saud Izzat. All rights reserved. @A_Y_TR
import pytest

from soc_employee_sm.config import Settings, load_settings


def test_defaults_are_sane():
    settings = Settings()
    assert settings.mode == "alert"
    assert settings.alert_min_severity == "medium"
    assert settings.incident_window_minutes == 30
    assert settings.digest_time == "08:00"


def test_env_file_is_read(tmp_path):
    path = tmp_path / ".env"
    path.write_text("UPSTREAM_URL=https://example.com/\nMODE=block\nFLOOD_THRESHOLD=99\n", encoding="utf-8")
    settings = load_settings(str(path), env={})
    assert settings.upstream_url == "https://example.com"
    assert settings.mode == "block"
    assert settings.flood_threshold == 99


def test_environment_wins_over_file(tmp_path):
    path = tmp_path / ".env"
    path.write_text("MODE=block\n", encoding="utf-8")
    settings = load_settings(str(path), env={"MODE": "alert"})
    assert settings.mode == "alert"


def test_unknown_mode_is_rejected(tmp_path):
    path = tmp_path / ".env"
    path.write_text("MODE=banana\n", encoding="utf-8")
    with pytest.raises(ValueError):
        load_settings(str(path), env={})


def test_bad_upstream_is_rejected(tmp_path):
    path = tmp_path / ".env"
    path.write_text("UPSTREAM_URL=example.com\n", encoding="utf-8")
    with pytest.raises(ValueError):
        load_settings(str(path), env={})


def test_telegram_needs_token_and_chat(tmp_path):
    path = tmp_path / ".env"
    path.write_text("TELEGRAM_ENABLED=true\n", encoding="utf-8")
    with pytest.raises(ValueError):
        load_settings(str(path), env={})


def test_missing_env_file_falls_back_to_defaults(tmp_path):
    settings = load_settings(str(tmp_path / "nope.env"), env={})
    assert settings.port == 8080


def test_severity_comparison():
    settings = Settings()
    assert settings.severity_at_least("critical", "high") is True
    assert settings.severity_at_least("low", "high") is False

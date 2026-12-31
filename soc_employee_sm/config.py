# SOC-EMPLOYEE-SM
# © 2026 Mohamed Abu Al-Saud Izzat. All rights reserved. @A_Y_TR
import ipaddress
import os
from dataclasses import dataclass, field
from functools import lru_cache
from pathlib import Path
from zoneinfo import available_timezones

SEVERITY_ORDER = ("low", "medium", "high", "critical")


@lru_cache(maxsize=32)
def exempt_networks(text):
    items = []
    for part in str(text or "").replace(";", ",").split(","):
        piece = part.strip()
        if not piece:
            continue
        try:
            items.append(ipaddress.ip_network(piece, strict=False))
        except ValueError:
            raise ValueError("EXEMPT_IPS has %s, which is not an address or a range" % piece)
    return tuple(items)


def _read_env_file(path):
    values = {}
    target = Path(path)
    if not path or not target.exists():
        return values
    for raw in target.read_text(encoding="utf-8").splitlines():
        line = raw.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        key, _, value = line.partition("=")
        values[key.strip()] = value.strip().strip('"').strip("'")
    return values


def _raw(name, default, env, file_values):
    if name in env:
        return env[name]
    if name in file_values:
        return file_values[name]
    return default


def _text(name, default, env, file_values):
    return str(_raw(name, default, env, file_values))


def _integer(name, default, env, file_values):
    return int(str(_raw(name, default, env, file_values)).strip())


def _decimal(name, default, env, file_values):
    return float(str(_raw(name, default, env, file_values)).strip())


def _flag(name, default, env, file_values):
    return str(_raw(name, default, env, file_values)).strip().lower() in ("1", "true", "yes", "on")


def _sequence(name, default, env, file_values):
    return tuple(part.strip() for part in str(_raw(name, default, env, file_values)).split(",") if part.strip())


@dataclass(frozen=True)
class Settings:
    host: str = "127.0.0.1"
    port: int = 8080
    upstream_url: str = "http://127.0.0.1:9000"
    mode: str = "alert"
    block_status: int = 403
    block_min_severity: str = "high"
    dashboard_path: str = "/_monitor"
    dashboard_username: str = "owner"
    dashboard_password: str = "change-me"
    secret_key: str = "change-me-too"
    database_path: str = "data/events.db"
    rules_dir: str = "rules"
    trust_proxy_headers: bool = True
    proxy_timeout: float = 15.0
    max_body_bytes: int = 1048576
    max_query_length: int = 4096
    max_params: int = 64
    max_header_count: int = 64
    max_header_bytes: int = 8192
    max_line_length: int = 8192
    snippet_length: int = 240
    telegram_enabled: bool = False
    telegram_bot_token: str = ""
    telegram_chat_id: str = ""
    telegram_api_base: str = "https://api.telegram.org"
    alert_min_severity: str = "medium"
    rule_cooldown_seconds: int = 60
    alert_max_per_hour: int = 20
    exempt_ips: str = ""
    log_retention_days: int = 30
    timezone: str = ""
    admin_password: str = ""
    brute_force_threshold: int = 8
    brute_force_window_seconds: int = 300
    login_paths: tuple = ("/login", "/signin", "/admin/login", "/wp-login.php", "/api/login", "/auth/login")
    flood_threshold: int = 120
    flood_window_seconds: int = 60
    notfound_threshold: int = 25
    notfound_window_seconds: int = 120
    ai_enabled: bool = True
    gemini_api_key: str = ""
    gemini_model: str = "gemini-3.5-flash-lite"
    ai_timeout_seconds: float = 12.0
    ai_max_calls_per_hour: int = 30
    ai_cache_size: int = 500
    ai_max_history_events: int = 10
    site_key: str = ""
    client_report_max_per_minute: int = 60
    incident_window_minutes: int = 30
    auto_close_minutes: int = 60
    log_watch_enabled: bool = False
    log_sources: str = ""
    log_format: str = "auto"
    log_watch_interval_seconds: int = 15
    log_max_lines_per_poll: int = 500
    windows_events_enabled: bool = False
    windows_events_path: str = ""
    packet_capture_enabled: bool = False
    packet_interface: str = ""
    packet_filter: str = "tcp port 80 or tcp port 443"
    packet_max_per_second: int = 200
    packet_snaplen: int = 2048
    ip_blocking_enabled: bool = False
    ip_block_threshold: int = 3
    ip_block_minutes: int = 60
    ip_block_window_hours: int = 24
    geoip_enabled: bool = True
    geoip_timeout_seconds: float = 3.0
    digest_enabled: bool = True
    digest_time: str = "08:00"
    health_check_enabled: bool = True
    health_check_path: str = "/"
    health_check_interval_seconds: int = 60
    health_check_timeout_seconds: float = 5.0
    health_failure_threshold: int = 2
    alert_categories: str = ""
    alert_severities: str = ""
    dashboard_page_size: int = 50
    console_lock_attempts: int = 5
    console_lock_minutes: int = 60
    console_suspicious_attempts: int = 3
    console_block_hours: int = 48
    analyst_enabled: bool = True

    def severity_at_least(self, severity, floor):
        try:
            return SEVERITY_ORDER.index(severity) >= SEVERITY_ORDER.index(floor)
        except ValueError:
            return False

    def is_exempt(self, address):
        if not self.exempt_ips:
            return False
        try:
            candidate = ipaddress.ip_address(str(address))
        except ValueError:
            return False
        return any(candidate in network for network in exempt_networks(self.exempt_ips))


def load_settings(env_path=".env", env=None):
    environment = dict(os.environ if env is None else env)
    file_values = _read_env_file(env_path)
    settings = Settings(
        host=_text("LISTEN_HOST", Settings.host, environment, file_values),
        port=_integer("LISTEN_PORT", Settings.port, environment, file_values),
        upstream_url=_text("UPSTREAM_URL", Settings.upstream_url, environment, file_values).rstrip("/"),
        mode=_text("MODE", Settings.mode, environment, file_values).strip().lower(),
        block_status=_integer("BLOCK_STATUS", Settings.block_status, environment, file_values),
        block_min_severity=_text("BLOCK_MIN_SEVERITY", Settings.block_min_severity, environment, file_values).strip().lower(),
        dashboard_path=_text("DASHBOARD_PATH", Settings.dashboard_path, environment, file_values).rstrip("/"),
        dashboard_username=_text("DASHBOARD_USERNAME", Settings.dashboard_username, environment, file_values),
        dashboard_password=_text("DASHBOARD_PASSWORD", Settings.dashboard_password, environment, file_values),
        secret_key=_text("SECRET_KEY", Settings.secret_key, environment, file_values),
        database_path=_text("DATABASE_PATH", Settings.database_path, environment, file_values),
        rules_dir=_text("RULES_DIR", Settings.rules_dir, environment, file_values),
        trust_proxy_headers=_flag("TRUST_PROXY_HEADERS", Settings.trust_proxy_headers, environment, file_values),
        proxy_timeout=_decimal("PROXY_TIMEOUT_SECONDS", Settings.proxy_timeout, environment, file_values),
        max_body_bytes=_integer("MAX_BODY_BYTES", Settings.max_body_bytes, environment, file_values),
        max_query_length=_integer("MAX_QUERY_LENGTH", Settings.max_query_length, environment, file_values),
        max_params=_integer("MAX_PARAMS", Settings.max_params, environment, file_values),
        max_header_count=_integer("MAX_HEADER_COUNT", Settings.max_header_count, environment, file_values),
        max_header_bytes=_integer("MAX_HEADER_BYTES", Settings.max_header_bytes, environment, file_values),
        max_line_length=_integer("MAX_LINE_LENGTH", Settings.max_line_length, environment, file_values),
        snippet_length=_integer("SNIPPET_LENGTH", Settings.snippet_length, environment, file_values),
        telegram_enabled=_flag("TELEGRAM_ENABLED", Settings.telegram_enabled, environment, file_values),
        telegram_bot_token=_text("TELEGRAM_BOT_TOKEN", Settings.telegram_bot_token, environment, file_values),
        telegram_chat_id=_text("TELEGRAM_CHAT_ID", Settings.telegram_chat_id, environment, file_values),
        telegram_api_base=_text("TELEGRAM_API_BASE", Settings.telegram_api_base, environment, file_values).rstrip("/"),
        alert_min_severity=_text("ALERT_MIN_SEVERITY", Settings.alert_min_severity, environment, file_values).strip().lower(),
        rule_cooldown_seconds=_integer("RULE_COOLDOWN_SECONDS", Settings.rule_cooldown_seconds, environment, file_values),
        alert_max_per_hour=_integer("ALERT_MAX_PER_HOUR", Settings.alert_max_per_hour, environment, file_values),
        exempt_ips=_text("EXEMPT_IPS", Settings.exempt_ips, environment, file_values),
        log_retention_days=_integer("LOG_RETENTION_DAYS", Settings.log_retention_days, environment, file_values),
        timezone=_text("TIMEZONE", Settings.timezone, environment, file_values),
        admin_password=_text("ADMIN_PASSWORD", Settings.admin_password, environment, file_values),
        brute_force_threshold=_integer("BRUTE_FORCE_THRESHOLD", Settings.brute_force_threshold, environment, file_values),
        brute_force_window_seconds=_integer("BRUTE_FORCE_WINDOW_SECONDS", Settings.brute_force_window_seconds, environment, file_values),
        login_paths=_sequence("LOGIN_PATHS", ",".join(Settings.login_paths), environment, file_values),
        flood_threshold=_integer("FLOOD_THRESHOLD", Settings.flood_threshold, environment, file_values),
        flood_window_seconds=_integer("FLOOD_WINDOW_SECONDS", Settings.flood_window_seconds, environment, file_values),
        notfound_threshold=_integer("NOTFOUND_THRESHOLD", Settings.notfound_threshold, environment, file_values),
        notfound_window_seconds=_integer("NOTFOUND_WINDOW_SECONDS", Settings.notfound_window_seconds, environment, file_values),
        ai_enabled=_flag("AI_ANALYSIS_ENABLED", Settings.ai_enabled, environment, file_values),
        gemini_api_key=_text("GEMINI_API_KEY", Settings.gemini_api_key, environment, file_values),
        gemini_model=_text("GEMINI_MODEL", Settings.gemini_model, environment, file_values),
        ai_timeout_seconds=_decimal("AI_TIMEOUT_SECONDS", Settings.ai_timeout_seconds, environment, file_values),
        ai_max_calls_per_hour=_integer("AI_MAX_CALLS_PER_HOUR", Settings.ai_max_calls_per_hour, environment, file_values),
        ai_cache_size=_integer("AI_CACHE_SIZE", Settings.ai_cache_size, environment, file_values),
        ai_max_history_events=_integer("AI_MAX_HISTORY_EVENTS", Settings.ai_max_history_events, environment, file_values),
        site_key=_text("SITE_KEY", Settings.site_key, environment, file_values),
        client_report_max_per_minute=_integer("CLIENT_REPORT_MAX_PER_MINUTE", Settings.client_report_max_per_minute, environment, file_values),
        ip_blocking_enabled=_flag("IP_BLOCKING_ENABLED", Settings.ip_blocking_enabled, environment, file_values),
        ip_block_threshold=_integer("IP_BLOCK_THRESHOLD", Settings.ip_block_threshold, environment, file_values),
        ip_block_minutes=_integer("IP_BLOCK_MINUTES", Settings.ip_block_minutes, environment, file_values),
        ip_block_window_hours=_integer("IP_BLOCK_WINDOW_HOURS", Settings.ip_block_window_hours, environment, file_values),
        log_watch_enabled=_flag("LOG_WATCH_ENABLED", Settings.log_watch_enabled, environment, file_values),
        log_sources=_text("LOG_SOURCES", Settings.log_sources, environment, file_values),
        log_format=_text("LOG_FORMAT", Settings.log_format, environment, file_values).strip().lower(),
        log_watch_interval_seconds=_integer("LOG_WATCH_INTERVAL_SECONDS", Settings.log_watch_interval_seconds, environment, file_values),
        log_max_lines_per_poll=_integer("LOG_MAX_LINES_PER_POLL", Settings.log_max_lines_per_poll, environment, file_values),
        windows_events_enabled=_flag("WINDOWS_EVENTS_ENABLED", Settings.windows_events_enabled, environment, file_values),
        windows_events_path=_text("WINDOWS_EVENTS_PATH", Settings.windows_events_path, environment, file_values),
        packet_capture_enabled=_flag("PACKET_CAPTURE_ENABLED", Settings.packet_capture_enabled, environment, file_values),
        packet_interface=_text("PACKET_INTERFACE", Settings.packet_interface, environment, file_values),
        packet_filter=_text("PACKET_FILTER", Settings.packet_filter, environment, file_values),
        packet_max_per_second=_integer("PACKET_MAX_PER_SECOND", Settings.packet_max_per_second, environment, file_values),
        packet_snaplen=_integer("PACKET_SNAPLEN", Settings.packet_snaplen, environment, file_values),
        auto_close_minutes=_integer("AUTO_CLOSE_MINUTES", Settings.auto_close_minutes, environment, file_values),
        incident_window_minutes=_integer("INCIDENT_WINDOW_MINUTES", Settings.incident_window_minutes, environment, file_values),
        geoip_enabled=_flag("GEOIP_ENABLED", Settings.geoip_enabled, environment, file_values),
        geoip_timeout_seconds=_decimal("GEOIP_TIMEOUT_SECONDS", Settings.geoip_timeout_seconds, environment, file_values),
        digest_enabled=_flag("DIGEST_ENABLED", Settings.digest_enabled, environment, file_values),
        digest_time=_text("DIGEST_TIME", Settings.digest_time, environment, file_values),
        health_check_enabled=_flag("HEALTH_CHECK_ENABLED", Settings.health_check_enabled, environment, file_values),
        health_check_path=_text("HEALTH_CHECK_PATH", Settings.health_check_path, environment, file_values),
        health_check_interval_seconds=_integer("HEALTH_CHECK_INTERVAL_SECONDS", Settings.health_check_interval_seconds, environment, file_values),
        health_check_timeout_seconds=_decimal("HEALTH_CHECK_TIMEOUT_SECONDS", Settings.health_check_timeout_seconds, environment, file_values),
        health_failure_threshold=_integer("HEALTH_FAILURE_THRESHOLD", Settings.health_failure_threshold, environment, file_values),
        alert_categories=_text("ALERT_CATEGORIES", Settings.alert_categories, environment, file_values),
        alert_severities=_text("ALERT_SEVERITIES", Settings.alert_severities, environment, file_values),
        dashboard_page_size=_integer("DASHBOARD_PAGE_SIZE", Settings.dashboard_page_size, environment, file_values),
        console_lock_attempts=_integer("CONSOLE_LOCK_ATTEMPTS", Settings.console_lock_attempts, environment, file_values),
        console_lock_minutes=_integer("CONSOLE_LOCK_MINUTES", Settings.console_lock_minutes, environment, file_values),
        console_suspicious_attempts=_integer("CONSOLE_SUSPICIOUS_ATTEMPTS", Settings.console_suspicious_attempts, environment, file_values),
        console_block_hours=_integer("CONSOLE_BLOCK_HOURS", Settings.console_block_hours, environment, file_values),
        analyst_enabled=_flag("ANALYST_ENABLED", Settings.analyst_enabled, environment, file_values),
    )
    validate_settings(settings)
    return settings


def validate_settings(settings):
    if settings.mode not in ("alert", "block"):
        raise ValueError("MODE must be alert or block")
    if not settings.upstream_url.startswith(("http://", "https://")):
        raise ValueError("UPSTREAM_URL must start with http:// or https://")
    if settings.alert_min_severity not in SEVERITY_ORDER:
        raise ValueError("ALERT_MIN_SEVERITY must be one of " + ", ".join(SEVERITY_ORDER))
    if settings.block_min_severity not in SEVERITY_ORDER:
        raise ValueError("BLOCK_MIN_SEVERITY must be one of " + ", ".join(SEVERITY_ORDER))
    if settings.telegram_enabled and (not settings.telegram_bot_token or not settings.telegram_chat_id):
        raise ValueError("TELEGRAM_ENABLED is on but TELEGRAM_BOT_TOKEN or TELEGRAM_CHAT_ID is empty")
    if settings.max_body_bytes < 1024:
        raise ValueError("MAX_BODY_BYTES is too small")
    if not str(settings.dashboard_path).startswith("/"):
        raise ValueError("DASHBOARD_PATH must start with a slash")
    if settings.console_lock_attempts < 1:
        raise ValueError("CONSOLE_LOCK_ATTEMPTS must be at least 1")
    if settings.console_block_hours < 1:
        raise ValueError("CONSOLE_BLOCK_HOURS must be at least 1")
    if settings.packet_capture_enabled and settings.packet_max_per_second < 1:
        raise ValueError("PACKET_MAX_PER_SECOND must be at least 1")
    if settings.log_format not in ("auto", "combined", "nginx", "apache", "caddy"):
        raise ValueError("LOG_FORMAT must be auto, combined, nginx, apache or caddy")
    if settings.windows_events_enabled and not settings.windows_events_path:
        raise ValueError("WINDOWS_EVENTS_PATH must point at the exported Windows log")
    if settings.alert_max_per_hour < 1:
        raise ValueError("ALERT_MAX_PER_HOUR must be at least 1")
    if settings.log_retention_days < 0:
        raise ValueError("LOG_RETENTION_DAYS cannot be negative")
    if settings.timezone and settings.timezone not in available_timezones():
        raise ValueError("TIMEZONE must be an IANA name such as Africa/Cairo")
    exempt_networks(settings.exempt_ips)

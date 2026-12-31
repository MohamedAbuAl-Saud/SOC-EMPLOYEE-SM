# SOC-EMPLOYEE-SM
# © 2026 Mohamed Abu Al-Saud Izzat. All rights reserved. @A_Y_TR
GROUPS = (
    {
        "title": "Connection and access",
        "note": "The values the first-run setup asks for. They are stored in .env, so the file, the terminal and this page all change the same thing.",
        "fields": (
            ("upstream_url", "Site to protect", "text", None, "The address the monitor forwards to. Applies immediately."),
            ("port", "Monitor port", "int", None, "The port the monitor listens on. Needs a restart."),
            ("dashboard_path", "Console path", "text", None, "The address of this console. Needs a restart, then open the new one."),
            ("admin_password", "Admin password", "secret", None, "Asked for before this admin section opens. The current one is masked. Leave it blank to keep it."),
            ("telegram_enabled", "Telegram alerts", "bool", None, "Send alerts to the chat. Applies immediately."),
            ("telegram_bot_token", "Telegram bot token", "secret", None, "From @BotFather. Masked here and never printed in full. Leave it blank to keep it."),
            ("telegram_chat_id", "Telegram chat id", "text", None, "The chat that receives the alerts. Applies immediately."),
            ("gemini_api_key", "Gemini API key", "secret", None, "A free key from aistudio.google.com/apikey. It writes the AI explanation on every alert and incident. Masked here."),
        ),
    },
    {
        "title": "Alert volume and retention",
        "note": "How much can reach the Telegram chat, and how long evidence is kept. These live in .env too.",
        "fields": (
            ("alert_max_per_hour", "Alerts per hour ceiling", "int", None, "The most messages the monitor sends in any hour, so a flood cannot get the bot throttled. Everything above it is counted, not sent."),
            ("rule_cooldown_seconds", "Repeat cooldown (seconds)", "int", None, "How long one rule stays quiet after it alerts, so a burst is one message with a count."),
            ("exempt_ips", "Exempt addresses", "text", None, "Comma separated addresses or ranges, for example 203.0.113.4,10.0.0.0/8. They are forwarded untouched: no rules, no alerts, no blocks."),
            ("log_retention_days", "Keep events (days)", "int", None, "Closed incidents and their events older than this are pruned. Open incidents are never deleted. 0 keeps everything."),
            ("timezone", "Timezone", "text", None, "For example Africa/Cairo. Sets the clock of the digest and the console. Needs a restart."),
        ),
    },
    {
        "title": "Detection and response",
        "note": "What counts as an alert, and what the monitor does when it sees one.",
        "fields": (
            ("mode", "Mode", "choice", ("alert", "block"), "alert records everything and forwards it. block answers the request with the block status instead."),
            ("alert_min_severity", "Alert from severity", "choice", ("low", "medium", "high", "critical"), "Anything at or above this severity raises an alert."),
            ("incident_window_minutes", "Incident window (minutes)", "int", None, "How long the same rule and source keep collecting into one incident."),
            ("auto_close_minutes", "Auto-close low-confidence incidents (minutes)", "int", None, "Incidents that never clear the alert bar are marked handled after this long. They are never deleted."),
            ("block_status", "Block response status", "int", None, "The HTTP status returned when a request is blocked."),
            ("block_min_severity", "Block from severity", "choice", ("low", "medium", "high", "critical"), "In block mode, the lowest severity that is answered with the block status."),
        ),
    },
    {
        "title": "Behaviour thresholds",
        "note": "The sliding windows behind brute force, flooding and path probing.",
        "fields": (
            ("brute_force_threshold", "Failed logins before an incident", "int", None, "Requests to a login path that fail this many times from one source."),
            ("brute_force_window_seconds", "Failed-login window (seconds)", "int", None, "The window those failures are counted in."),
            ("flood_threshold", "Requests before a flood incident", "int", None, "Requests from one source inside the window."),
            ("flood_window_seconds", "Flood window (seconds)", "int", None, "The window the flood count uses."),
            ("notfound_threshold", "Missing paths before an incident", "int", None, "404s from one source, which is what a path scan looks like."),
            ("notfound_window_seconds", "Missing-path window (seconds)", "int", None, "The window those 404s are counted in."),
        ),
    },
    {
        "title": "Console protection",
        "note": "How the sign-in page defends itself.",
        "fields": (
            ("console_lock_attempts", "Wrong passwords before a lock", "int", None, "After this many wrong passwords the source is locked out of the console."),
            ("console_lock_minutes", "Lock length (minutes)", "int", None, "How long the lock holds. A correct password does not skip it."),
            ("console_suspicious_attempts", "Suspicious attempts before a block", "int", None, "Sign-in attempts made while locked out, and console requests that match a rule, count towards a block."),
            ("console_block_hours", "Block length (hours)", "int", None, "How long a suspicious source stays blocked, on the console and on the site."),
        ),
    },
    {
        "title": "Address blocking",
        "note": "Automatic blocking after repeated confirmed incidents.",
        "fields": (
            ("ip_blocking_enabled", "Automatic address blocking", "bool", None, "Off by default. When on, a source with enough confirmed incidents is blocked automatically."),
            ("ip_block_threshold", "Confirmed incidents before a block", "int", None, "Escalated high or critical incidents from one source inside the window."),
            ("ip_block_window_hours", "Counting window (hours)", "int", None, "How far back those incidents are counted."),
            ("ip_block_minutes", "Block length (minutes)", "int", None, "How long an automatic block lasts. Every block is listed and can be lifted by hand."),
        ),
    },
    {
        "title": "Log sources",
        "note": "Which sources feed the rules. Each one is switched here, and the status page shows which are live.",
        "fields": (
            ("log_watch_enabled", "Server log monitoring", "bool", None, "Read nginx access and error logs, auth and syslog from the server."),
            ("log_sources", "Log files", "text", None, "Comma separated paths, for example /var/log/nginx/access.log,/var/log/auth.log"),
            ("log_format", "Access log format", "choice", ("auto", "combined", "nginx", "apache", "caddy"), "auto reads nginx, Apache and any combined-format log, and Caddy's JSON log. A line in a format it does not know is skipped, never fatal."),
            ("log_watch_interval_seconds", "Poll interval (seconds)", "int", None, "How often the files are read."),
            ("log_max_lines_per_poll", "Lines per poll", "int", None, "A ceiling so a huge log cannot stall the monitor."),
            ("windows_events_enabled", "Windows Event Log", "bool", None, "Read a Windows security log exported to this server as JSON lines or XML."),
            ("windows_events_path", "Windows log file", "text", None, "The exported file. The setup is in docs/windows-events.md."),
            ("packet_capture_enabled", "Raw packet capture", "bool", None, "Needs root and scapy. Off by default; the status page says why when it cannot start."),
            ("packet_interface", "Capture interface", "text", None, "For example eth0, or empty to let the capture library choose."),
            ("packet_filter", "Capture filter", "text", None, "A BPF filter such as tcp port 80 or tcp port 443."),
            ("packet_max_per_second", "Packets per second ceiling", "int", None, "Stops a busy interface from overwhelming the monitor."),
        ),
    },
    {
        "title": "Analysis and reporting",
        "note": "The analyst team, the daily digest and the country lookup.",
        "fields": (
            ("ai_enabled", "AI analysis", "bool", None, "Adds the model reading to alerts and incidents. It needs the Gemini key above."),
            ("gemini_model", "Model", "text", None, "The Gemini model name."),
            ("ai_timeout_seconds", "Model timeout (seconds)", "float", None, "How long the monitor waits before it falls back to the rule text."),
            ("ai_max_calls_per_hour", "Model calls per hour", "int", None, "A hard cap, so a busy day cannot run up a bill."),
            ("analyst_enabled", "SOC analyst team", "bool", None, "The four-stage review of every escalated incident."),
            ("digest_enabled", "Daily digest", "bool", None, "One summary message a day."),
            ("digest_time", "Digest time", "text", None, "Local time, 24-hour, for example 08:00."),
            ("geoip_enabled", "Country lookup", "bool", None, "Resolves the country of a source address in the background."),
        ),
    },
    {
        "title": "Service",
        "note": "How much the monitor keeps in one request.",
        "fields": (
            ("proxy_timeout", "Upstream timeout (seconds)", "float", None, "How long to wait for the site before calling it a timeout."),
            ("snippet_length", "Evidence snippet length", "int", None, "How much of the matched fragment is kept."),
            ("max_body_bytes", "Largest accepted body (bytes)", "int", None, "A bigger body is refused and recorded."),
            ("dashboard_page_size", "Console page size", "int", None, "Rows per page in the event log."),
            ("trust_proxy_headers", "Trust X-Forwarded-For", "bool", None, "On when a reverse proxy sits in front, so the real client address is used."),
            ("health_check_enabled", "Health checks", "bool", None, "Checks the site and alerts when it goes down or comes back."),
            ("health_check_path", "Health check path", "text", None, "The path requested on the site."),
            ("health_check_interval_seconds", "Health check interval (seconds)", "int", None, "How often the site is checked."),
        ),
    },
)

ENV_NAMES = {
    "upstream_url": "UPSTREAM_URL",
    "port": "LISTEN_PORT",
    "dashboard_path": "DASHBOARD_PATH",
    "admin_password": "ADMIN_PASSWORD",
    "telegram_enabled": "TELEGRAM_ENABLED",
    "telegram_bot_token": "TELEGRAM_BOT_TOKEN",
    "telegram_chat_id": "TELEGRAM_CHAT_ID",
    "gemini_api_key": "GEMINI_API_KEY",
    "alert_max_per_hour": "ALERT_MAX_PER_HOUR",
    "rule_cooldown_seconds": "RULE_COOLDOWN_SECONDS",
    "exempt_ips": "EXEMPT_IPS",
    "log_retention_days": "LOG_RETENTION_DAYS",
    "timezone": "TIMEZONE",
}

SERVER_ONLY = (
    ("LISTEN_HOST", "host", "Bind address of the monitor."),
    ("DATABASE_PATH", "database_path", "Where the SQLite database lives."),
    ("RULES_DIR", "rules_dir", "Where the rule files are read from."),
    ("SECRET_KEY", "secret_key", "Session signing key, generated at first run."),
    ("SITE_KEY", "site_key", "Shared key for the browser error reporting endpoint."),
)


def fields():
    for group in GROUPS:
        for field in group["fields"]:
            yield field


def editable():
    return {field[0]: field[2] for field in fields()}


def labels():
    return {field[0]: field[1] for field in fields()}


def groups():
    return GROUPS


def core_names():
    return tuple(ENV_NAMES)

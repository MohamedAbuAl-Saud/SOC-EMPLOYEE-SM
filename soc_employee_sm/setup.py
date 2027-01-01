# SOC-EMPLOYEE-SM
# © 2026 Mohamed Abu Al-Saud Izzat. All rights reserved. @A_Y_TR
import getpass
import ipaddress
import os
import re
import secrets
import time
from pathlib import Path
from zoneinfo import available_timezones

from . import settings_registry

URL = re.compile(r"^https?://[A-Za-z0-9._~:/?#\[\]@!$&'()*+,;=%-]+$")
TOKEN = re.compile(r"^\d{5,}:[A-Za-z0-9_-]{30,}$")
CHAT = re.compile(r"^(-?\d{5,20}|@[A-Za-z][A-Za-z0-9_]{3,31})$")
GEMINI = re.compile(r"^AIza[0-9A-Za-z_-]{10,}$")
CONSOLE_PATH = re.compile(r"^/[A-Za-z0-9_][A-Za-z0-9._-]{2,39}$")

RESERVED_PATHS = {"static", "admin", "health", "login", "logout", "report", "incidents", "incident", "event", "api", "favicon.ico"}

PLACEHOLDER_SECRETS = {"change-this-to-a-long-random-string", "change-me-too", "secret", "changeme"}

REQUIRED = ("UPSTREAM_URL", "TELEGRAM_BOT_TOKEN", "TELEGRAM_CHAT_ID", "GEMINI_API_KEY", "DASHBOARD_PATH")

RESTART = (
    ("LISTEN_HOST", "host"),
    ("LISTEN_PORT", "port"),
    ("DASHBOARD_PATH", "dashboard_path"),
    ("DATABASE_PATH", "database_path"),
    ("RULES_DIR", "rules_dir"),
    ("SECRET_KEY", "secret_key"),
    ("TIMEZONE", "timezone"),
)

WIZARD = (
    ("upstream_url", "UPSTREAM_URL", "Site to protect, the address the monitor forwards to", "text", "http://127.0.0.1:9000"),
    ("port", "LISTEN_PORT", "Port the monitor listens on", "int", "8080"),
    ("telegram_bot_token", "TELEGRAM_BOT_TOKEN", "Telegram bot token from @BotFather", "secret", ""),
    ("telegram_chat_id", "TELEGRAM_CHAT_ID", "Telegram chat id for the alerts", "text", ""),
    ("gemini_api_key", "GEMINI_API_KEY", "Gemini API key from aistudio.google.com/apikey", "secret", ""),
    ("dashboard_path", "DASHBOARD_PATH", "Console path, the address you open the dashboard at", "text", ""),
    ("dashboard_password", "DASHBOARD_PASSWORD", "Console sign-in password", "password", ""),
    ("admin_password", "ADMIN_PASSWORD", "Admin password, asked for again before the admin section opens", "password", ""),
    ("alert_max_per_hour", "ALERT_MAX_PER_HOUR", "Most alerts sent in any one hour", "int", "20"),
    ("rule_cooldown_seconds", "RULE_COOLDOWN_SECONDS", "Seconds one rule stays quiet after it alerts", "int", "60"),
    ("exempt_ips", "EXEMPT_IPS", "Addresses to leave alone, comma separated, Enter for none", "text", ""),
    ("log_retention_days", "LOG_RETENTION_DAYS", "Days of events to keep, 0 keeps everything", "int", "30"),
    ("timezone", "TIMEZONE", "Timezone", "text", None),
)

SECRET_WORDS = ("secret", "token", "key", "password")


def read_env(path):
    values = {}
    target = Path(path) if path else None
    if not target or not target.exists():
        return values
    for raw in target.read_text(encoding="utf-8").splitlines():
        line = raw.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        key, _, value = line.partition("=")
        values[key.strip()] = value.strip().strip('"').strip("'")
    return values


def write_values(path, values):
    target = Path(path)
    if target.exists():
        lines = target.read_text(encoding="utf-8").splitlines()
    else:
        template = target.parent / ".env.example"
        if template.exists():
            lines = template.read_text(encoding="utf-8").splitlines()
        else:
            lines = ["SETTINGS_VERSION=1"]
    pending = {key: str(value) for key, value in values.items()}
    for index, line in enumerate(lines):
        stripped = line.strip()
        if not stripped or stripped.startswith("#") or "=" not in stripped:
            continue
        key = stripped.partition("=")[0].strip()
        if key in pending:
            lines[index] = "%s=%s" % (key, pending.pop(key))
    for key, value in pending.items():
        lines.append("%s=%s" % (key, value))
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_text("\n".join(lines).rstrip("\n") + "\n", encoding="utf-8")
    try:
        os.chmod(target, 0o600)
    except OSError:
        pass
    return target


def check(name, value):
    text = "" if value is None else str(value).strip()
    if name == "upstream_url":
        if not text:
            raise ValueError("The site address is required, for example http://127.0.0.1:9000")
        if not URL.match(text):
            raise ValueError("Use a full address starting with http:// or https://")
        if not text.split("//", 1)[-1].split("/")[0]:
            raise ValueError("That address has no host in it")
        return text.rstrip("/")
    if name == "port":
        return _number(text, 1, 65535, "The port must be a whole number between 1 and 65535")
    if name == "dashboard_path":
        candidate = text if text.startswith("/") else "/" + text
        if not CONSOLE_PATH.match(candidate):
            raise ValueError("Use 3 to 40 letters, digits, dots, dashes or underscores after the slash")
        if candidate.strip("/").lower() in RESERVED_PATHS:
            raise ValueError("%s is reserved by the monitor. Pick another path." % candidate)
        return candidate
    if name == "admin_password":
        if len(text) < 12:
            raise ValueError("The admin password needs at least 12 characters")
        if " " in text:
            raise ValueError("The admin password cannot contain spaces")
        return text
    if name == "dashboard_password":
        if len(text) < 8:
            raise ValueError("The console password needs at least 8 characters")
        return text
    if name == "telegram_bot_token":
        if not text:
            return ""
        if not TOKEN.match(text):
            raise ValueError("A bot token looks like 123456789:AAH... from @BotFather")
        return text
    if name == "telegram_chat_id":
        if not text:
            return ""
        if not CHAT.match(text):
            raise ValueError("A chat id is a number such as 123456789, or @channelname")
        return text
    if name == "gemini_api_key":
        if not text:
            return ""
        if not GEMINI.match(text):
            raise ValueError("A Gemini key starts with AIza and is about 39 characters")
        return text
    if name == "telegram_enabled":
        return "true" if text.lower() in ("1", "true", "yes", "on") else "false"
    if name == "alert_max_per_hour":
        return _number(text, 1, 20000, "The hourly ceiling must be between 1 and 20000")
    if name == "rule_cooldown_seconds":
        return _number(text, 0, 86400, "The cooldown must be between 0 and 86400 seconds")
    if name == "log_retention_days":
        return _number(text, 0, 3650, "The retention must be between 0 and 3650 days")
    if name == "exempt_ips":
        return ",".join(networks(text))
    if name == "timezone":
        if not text:
            return ""
        if text not in available_timezones():
            raise ValueError("Use an IANA name such as Africa/Cairo or Europe/London")
        return text
    raise ValueError("Unknown setting %s" % name)


def _number(text, low, high, message):
    try:
        number = int(text)
    except (TypeError, ValueError):
        raise ValueError(message)
    if number < low or number > high:
        raise ValueError(message)
    return str(number)


def networks(text):
    items = []
    for part in str(text or "").replace(";", ",").split(","):
        piece = part.strip()
        if not piece:
            continue
        try:
            items.append(str(ipaddress.ip_network(piece, strict=False)))
        except ValueError:
            raise ValueError("%s is not an IP address or a range such as 10.0.0.0/8" % piece)
    return items


def mask(value, name=""):
    text = str(value or "")
    if not text:
        return "not set"
    secret = any(word in str(name).lower() for word in SECRET_WORDS)
    if not secret:
        return text
    if len(text) <= 4:
        return "*" * 8
    return text[:4] + "*" * (len(text) - 4)


def needs_setup(path):
    values = read_env(path)
    if not values:
        return True
    return not values.get("UPSTREAM_URL") or not values.get("LISTEN_PORT")


def ensure_secrets(path):
    if not Path(path).exists():
        return {}
    values = read_env(path)
    generated = {}
    if not values.get("SECRET_KEY") or values["SECRET_KEY"] in PLACEHOLDER_SECRETS:
        generated["SECRET_KEY"] = secrets.token_hex(24)
    if not values.get("SITE_KEY"):
        generated["SITE_KEY"] = secrets.token_hex(16)
    if generated:
        write_values(path, generated)
    return generated


def system_timezone():
    try:
        name = Path("/etc/timezone").read_text(encoding="utf-8").strip()
        if name in available_timezones():
            return name
    except OSError:
        pass
    marker = "zoneinfo/"
    target = os.path.realpath("/etc/localtime")
    if marker in target:
        name = target.split(marker, 1)[1]
        if name in available_timezones():
            return name
    return "UTC"


def apply_timezone(name):
    if not name:
        return
    os.environ["TZ"] = name
    if hasattr(time, "tzset"):
        time.tzset()


def restart_pending(settings, startup):
    if not startup:
        return []
    return [env_name for env_name, attribute in RESTART if startup.get(attribute) != getattr(settings, attribute, None)]


def run_wizard(path, ask=None, ask_password=None, confirm=None, out=None):
    ask = ask or _ask
    ask_password = ask_password or _ask_password
    confirm = confirm or _confirm
    out = out or _say
    values = read_env(path)
    answers = {}
    admin_generated = False
    out("")
    out("SOC-EMPLOYEE-SM first run")
    out("Enter keeps the value in brackets. What you type for a token, a key or a password is not printed.")
    out("")
    for attribute, env_name, question, kind, fallback in WIZARD:
        if env_name == "LISTEN_PORT":
            answers[env_name] = _port(values, ask, confirm, out)
            continue
        if env_name == "ADMIN_PASSWORD":
            answers[env_name], admin_generated = _admin_password(values, ask_password, out)
            continue
        current = values.get(env_name, "")
        if fallback is None:
            fallback = system_timezone()
        default = current if current else fallback
        answers[env_name] = _collect(attribute, env_name, question, default, kind, ask, ask_password, out, current)
    answers["TELEGRAM_ENABLED"] = "true" if answers["TELEGRAM_BOT_TOKEN"] and answers["TELEGRAM_CHAT_ID"] else "false"
    answers["ANALYST_ENABLED"] = "true"
    answers["SETTINGS_VERSION"] = values.get("SETTINGS_VERSION", "1")
    write_values(path, answers)
    ensure_secrets(path)
    _summary(path, answers, out, admin_generated)
    return answers


def _port(values, ask, confirm, out):
    current = values.get("LISTEN_PORT", "")
    default = current or "8080"
    if default == "8080" and confirm("Use the default port 8080?", True):
        return "8080"
    for _attempt in range(6):
        answer = ask("Port the monitor listens on, the site is served on it too", default)
        try:
            return check("port", answer)
        except ValueError as problem:
            out("  %s" % problem)
    raise SystemExit("Setup stopped: the port was not accepted.")


def _admin_password(values, ask_password, out):
    current = values.get("ADMIN_PASSWORD", "")
    for _attempt in range(6):
        typed = ask_password("Admin password for the admin section, Enter generates one", current)
        if not typed:
            if current:
                return current, False
            out("  A password was generated for you. It is shown once at the end and saved in .env.")
            return secrets.token_urlsafe(18), True
        try:
            return check("admin_password", typed), False
        except ValueError as problem:
            out("  %s" % problem)
    raise SystemExit("Setup stopped: the admin password was not accepted.")


def _collect(attribute, env_name, question, default, kind, ask, ask_password, out, current):
    for _attempt in range(6):
        if kind in ("password", "secret"):
            typed = ask_password(question, current)
            answer = typed or default
        else:
            answer = ask(question, default)
        try:
            clean = check(attribute, answer)
        except ValueError as problem:
            out("  %s" % problem)
            continue
        if env_name in REQUIRED and not clean:
            out("  %s is required. Type it to continue." % settings_registry.labels().get(attribute, env_name))
            continue
        return clean
    raise SystemExit("Setup stopped: %s was not accepted." % settings_registry.labels().get(attribute, attribute))


def _summary(path, answers, out, admin_generated=False):
    out("")
    out("Saved to %s" % path)
    out("")
    out("  Site to protect : %s" % answers["UPSTREAM_URL"])
    out("  Console         : http://127.0.0.1:%s%s" % (answers["LISTEN_PORT"], answers["DASHBOARD_PATH"]))
    out("  Admin section   : %s" % ("a generated password, shown once below" if admin_generated else "the password you typed"))
    out("  Alerts          : Telegram on")
    out("  AI analysis     : on, the key writes the explanation on every alert")
    out("  Alert ceiling   : %s per hour, %s seconds cooldown per rule" % (answers["ALERT_MAX_PER_HOUR"], answers["RULE_COOLDOWN_SECONDS"]))
    out("  Left alone      : %s" % (answers["EXEMPT_IPS"] or "nobody"))
    out("  Keeping events  : %s" % ("everything" if answers["LOG_RETENTION_DAYS"] == "0" else "%s days" % answers["LOG_RETENTION_DAYS"]))
    out("  Timezone        : %s" % (answers["TIMEZONE"] or "the server clock"))
    out("")
    if admin_generated:
        out("Admin password, generated now and shown once: %s" % answers["ADMIN_PASSWORD"])
        out("It is in %s as ADMIN_PASSWORD, so the file keeps it." % path)
        out("")
    out("The console password and the admin password are in %s with mode 600." % path)
    out("Change any of this later in the file, with soc-employee-sm settings, or in the admin page.")
    out("Start the monitor with: python3 run.py")
    out("")


def _ask(question, default):
    shown = "" if default is None else str(default)
    answer = input("  %s [%s]: " % (question, shown))
    return answer if answer.strip() else shown


def _ask_password(question, current):
    prompt = "  %s" % question
    if current:
        prompt = prompt + " (Enter keeps the saved one)"
    return getpass.getpass(prompt + ": ")


def _confirm(question, default):
    shown = "Y/n" if default else "y/N"
    answer = input("  %s [%s]: " % (question, shown)).strip().lower()
    if not answer:
        return default
    return answer in ("y", "yes")


def _say(line):
    print(line)

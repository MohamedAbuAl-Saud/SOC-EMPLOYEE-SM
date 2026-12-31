# SOC-EMPLOYEE-SM
# © 2026 Mohamed Abu Al-Saud Izzat. All rights reserved. @A_Y_TR
import argparse
import getpass
import re
import sys
import time
from pathlib import Path

from .accounts import hash_password
from .storage import Store

NAME = re.compile(r"^[A-Za-z0-9_][A-Za-z0-9._-]{2,39}$")
RESERVED = {"static", "admin", "health", "login", "logout", "report", "incidents", "incident", "event", "api", "favicon.ico"}


def read_env(path):
    values = {}
    target = Path(path)
    if not target.exists():
        return values
    for raw in target.read_text(encoding="utf-8").splitlines():
        line = raw.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        key, _, value = line.partition("=")
        values[key.strip()] = value.strip().strip('"').strip("'")
    return values


def write_env(path, key, value):
    target = Path(path)
    lines = target.read_text(encoding="utf-8").splitlines()
    replaced = False
    for index, line in enumerate(lines):
        if line.strip().startswith(key + "="):
            lines[index] = "%s=%s" % (key, value)
            replaced = True
    if not replaced:
        lines.append("%s=%s" % (key, value))
    target.write_text("\n".join(lines) + "\n", encoding="utf-8")


def database_file(install_dir, values):
    raw = values.get("DATABASE_PATH", "data/events.db")
    if raw.startswith("/data/"):
        return Path(install_dir) / "data" / raw[len("/data/"):]
    if raw.startswith("/"):
        return Path(raw)
    return Path(install_dir) / raw


def console_url(values):
    path = values.get("DASHBOARD_PATH", "/_monitor").rstrip("/")
    port = values.get("LISTEN_PORT", "8080")
    return "http://127.0.0.1:%s%s" % (port, path)


def open_store(install_dir, values):
    target = database_file(install_dir, values)
    if not target.exists():
        raise SystemExit("No database at %s. Start the monitor once, then run this command again." % target)
    return Store(str(target))


def ask_password(confirm=True):
    first = getpass.getpass("New console password: ")
    if len(first) < 8:
        raise SystemExit("The password must be at least 8 characters.")
    if confirm and getpass.getpass("Repeat it: ") != first:
        raise SystemExit("The two passwords did not match. Nothing was changed.")
    return first


def change_password(install_dir, username=None, new_password=None):
    env_file = Path(install_dir) / ".env"
    values = read_env(env_file)
    username = username or values.get("DASHBOARD_USERNAME", "owner")
    store = open_store(install_dir, values)
    if not store.account(username):
        raise SystemExit("There is no account called %s in this installation." % username)
    password = new_password or ask_password()
    if len(password) < 8:
        raise SystemExit("The password must be at least 8 characters.")
    store.set_password(username, hash_password(password))
    store.add_audit(
        {
            "ts": time.strftime("%Y-%m-%d %H:%M:%S", time.gmtime()),
            "actor": "operator",
            "action": "account.password",
            "target": username,
            "detail": "password changed from the command line",
            "ip": "",
        }
    )
    if env_file.exists():
        write_env(env_file, "DASHBOARD_PASSWORD", password)
    print("Password changed for %s. It works at the next sign-in, no restart needed." % username)
    return True


def check_path(value):
    value = str(value or "").strip().strip("/")
    if not NAME.match(value):
        raise SystemExit("Use 3 to 40 letters, digits, dots, dashes or underscores, starting with a letter or digit.")
    if value.lower() in RESERVED:
        raise SystemExit("%s is reserved by the monitor. Pick another path." % value)
    return "/" + value


def change_path(install_dir, new_path=None):
    env_file = Path(install_dir) / ".env"
    if not env_file.exists():
        raise SystemExit("No .env in %s." % install_dir)
    values = read_env(env_file)
    current = values.get("DASHBOARD_PATH", "/_monitor")
    value = new_path or input("New console path, without the leading slash [%s]: " % current.strip("/")) or current
    path = check_path(value)
    write_env(env_file, "DASHBOARD_PATH", path)
    values["DASHBOARD_PATH"] = path
    print("Console path is now %s" % path)
    print("Open it at %s once the monitor restarts." % console_url(values))
    return path


def status(install_dir):
    env_file = Path(install_dir) / ".env"
    values = read_env(env_file)
    print("Install directory : %s" % install_dir)
    print("Console           : %s" % console_url(values))
    print("Protecting        : %s" % values.get("UPSTREAM_URL", "not set"))
    print("Telegram alerts   : %s" % ("on" if values.get("TELEGRAM_ENABLED") == "true" else "off"))
    print("Analyst team      : %s" % ("on" if values.get("ANALYST_ENABLED", "true") == "true" else "off"))
    print("Database          : %s" % database_file(install_dir, values))
    store = open_store(install_dir, values)
    accounts = store.accounts()
    print("Accounts          : %s" % ", ".join("%s (%s)" % (row["username"], row["role"]) for row in accounts))
    blocks = store.active_blocks()
    print("Blocked addresses : %s" % (", ".join(row["ip"] for row in blocks) if blocks else "none"))
    return values


def unblock(install_dir, ip):
    values = read_env(Path(install_dir) / ".env")
    store = open_store(install_dir, values)
    removed = store.remove_block(ip)
    print("%s %s" % (ip, "unblocked" if removed else "was not blocked"))
    return bool(removed)


def main(argv=None):
    parser = argparse.ArgumentParser(prog="soc-employee-sm", description="Maintenance commands for this installation.")
    parser.add_argument("--dir", default="/opt/soc-employee-sm", help="install directory")
    parser.add_argument("--username", default=None, help="account to change, defaults to the owner account")
    commands = parser.add_subparsers(dest="command")
    password = commands.add_parser("password", help="change the console password")
    password.add_argument("--value", default=None, help=argparse.SUPPRESS)
    path = commands.add_parser("path", help="show or change the console path")
    path.add_argument("value", nargs="?", default=None, help="new path, without the leading slash")
    commands.add_parser("status", help="show the current setup")
    block = commands.add_parser("unblock", help="lift a block on one address")
    block.add_argument("ip")
    args = parser.parse_args(argv)
    if args.command == "password":
        return 0 if change_password(args.dir, args.username, args.value) else 1
    if args.command == "path":
        change_path(args.dir, args.value)
        return 0
    if args.command == "status":
        status(args.dir)
        return 0
    if args.command == "unblock":
        return 0 if unblock(args.dir, args.ip) else 1
    parser.print_help()
    return 2


if __name__ == "__main__":
    sys.exit(main())

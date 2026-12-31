# SOC-EMPLOYEE-SM
# © 2026 Mohamed Abu Al-Saud Izzat. All rights reserved. @A_Y_TR
import json
import re

LINUX_SUDO = re.compile(r"sudo:\s+(?P<user>\S+)\s*:.*COMMAND=(?P<command>.+)$")
LINUX_SERVICE = re.compile(r"(?:systemctl|service)\s+(?:start|stop|restart|enable|disable)\s+(?P<unit>[\w@.\-]+)", re.IGNORECASE)
LINUX_ACCEPTED = re.compile(r"Accepted (?:password|publickey) for (?P<user>\S+) from (?P<ip>\d{1,3}(?:\.\d{1,3}){3})")
LINUX_FAILED = re.compile(r"(?:Failed password|Invalid user|authentication failure).*?(?:from )?(?P<ip>\d{1,3}(?:\.\d{1,3}){3})")

WINDOWS_IDS = {
    4624: ("win-logon-success", "Successful Windows logon", "medium", "T1078"),
    4625: ("win-logon-failure", "Failed Windows logon", "high", "T1110.001"),
    4720: ("win-account-created", "Windows account created", "high", "T1136"),
    4726: ("win-account-deleted", "Windows account deleted", "medium", "T1098"),
    4732: ("win-group-change", "Windows group membership changed", "high", "T1098"),
    7045: ("win-service-installed", "Windows service installed", "high", "T1543.003"),
}


def parse_windows(line):
    text = line.strip()
    if not text:
        return None
    try:
        document = json.loads(text)
    except ValueError:
        return None
    if not isinstance(document, dict):
        return None
    try:
        event_id = int(document.get("EventID") or document.get("event_id") or 0)
    except (TypeError, ValueError):
        return None
    known = WINDOWS_IDS.get(event_id)
    if not known:
        return None
    rule_id, name, severity, technique = known
    fields = document.get("Data") or document.get("data") or {}
    user = str(fields.get("TargetUserName") or fields.get("SubjectUserName") or document.get("User") or "")
    ip = str(fields.get("IpAddress") or document.get("IpAddress") or "")
    if ip in ("-", "::1", "127.0.0.1"):
        ip = ip if ip == "127.0.0.1" else ""
    detail = "%s on %s" % (name, document.get("Computer") or document.get("computer") or "the host")
    if user:
        detail += ", account %s" % user
    if fields.get("ServiceName") or document.get("ServiceName"):
        detail += ", service %s" % (fields.get("ServiceName") or document.get("ServiceName"))
    return {
        "rule_id": rule_id,
        "name": name,
        "severity": severity,
        "technique": technique,
        "detail": detail[:300],
        "ip": ip,
        "user": user,
        "event_id": event_id,
        "ts": document.get("TimeCreated") or document.get("time") or "",
    }


def parse_linux(line):
    if not line.strip():
        return None
    sudo = LINUX_SUDO.search(line)
    if sudo:
        return {
            "rule_id": "linux-sudo",
            "name": "Privileged command through sudo",
            "severity": "medium",
            "technique": "T1548.003",
            "detail": "%s ran: %s" % (sudo.group("user"), sudo.group("command").strip()[:200]),
            "ip": "",
            "user": sudo.group("user"),
        }
    accepted = LINUX_ACCEPTED.search(line)
    if accepted:
        return {
            "rule_id": "linux-login-success",
            "name": "Successful login on the host",
            "severity": "low",
            "technique": "T1078",
            "detail": "%s logged in from %s" % (accepted.group("user"), accepted.group("ip")),
            "ip": accepted.group("ip"),
            "user": accepted.group("user"),
        }
    failed = LINUX_FAILED.search(line)
    if failed:
        return {
            "rule_id": "auth-failure",
            "name": "Failed authentication on the host",
            "severity": "high",
            "technique": "T1110.001",
            "detail": line.strip()[:300],
            "ip": failed.group("ip"),
            "user": "",
        }
    service = LINUX_SERVICE.search(line)
    if service:
        return {
            "rule_id": "linux-service-change",
            "name": "Service started, stopped or enabled on the host",
            "severity": "medium",
            "technique": "T1543.002",
            "detail": line.strip()[:300],
            "ip": "",
            "user": "",
        }
    return None


def parse_caddy(line):
    text = line.strip()
    if not text.startswith("{"):
        return None
    try:
        document = json.loads(text)
    except ValueError:
        return None
    request = document.get("request")
    if not isinstance(request, dict):
        return None
    uri = str(request.get("uri") or "/")
    path, _, query = uri.partition("?")
    headers = request.get("headers") or {}
    agent = ""
    if isinstance(headers, dict):
        value = headers.get("User-Agent") or headers.get("user-agent") or ""
        agent = value[0] if isinstance(value, list) and value else str(value)
    try:
        status = int(document.get("status") or 0)
    except (TypeError, ValueError):
        status = 0
    return {
        "method": str(request.get("method") or "GET"),
        "path": path or "/",
        "query": query,
        "ip": str(request.get("remote_ip") or ""),
        "user_agent": agent,
        "status": status,
    }


def looks_like_caddy(line):
    return line.strip().startswith("{")


def source_for(path):
    name = str(path).lower()
    if name.endswith(".jsonl") or name.endswith(".json") or "windows" in name or "security.evtx" in name:
        return "windows"
    return "linux"

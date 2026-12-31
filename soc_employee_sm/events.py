# SOC-EMPLOYEE-SM
# © 2026 Mohamed Abu Al-Saud Izzat. All rights reserved. @A_Y_TR
from dataclasses import dataclass
from datetime import datetime, timezone

KIND_ATTACK = "attack"
KIND_ERROR = "error"


@dataclass(frozen=True)
class Event:
    kind: str
    rule_id: str
    rule_name: str
    category: str
    severity: str
    action: str
    ip: str
    method: str
    path: str
    query: str = ""
    target: str = ""
    snippet: str = ""
    user_agent: str = ""
    url: str = ""
    headers: str = ""
    body: str = ""
    packet: str = ""
    source: str = ""
    signature: str = ""
    status_code: int = 0
    ts: str = ""
    id: int = 0
    incident_id: int = 0

    def stamp(self):
        if self.ts:
            return self
        moment = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S")
        return Event(**{**self.__dict__, "ts": moment})


def request_url(parts):
    return parts.path + (("?" + parts.query) if parts.query else "")


def attack_event(match, parts, action, status_code=0, ip=""):
    return Event(
        kind=KIND_ATTACK,
        rule_id=match.rule_id,
        rule_name=match.rule_name,
        category=match.category,
        severity=match.severity,
        action=action,
        ip=ip or parts.client_ip,
        method=parts.method,
        path=parts.path,
        query=parts.query,
        target=match.target,
        snippet=match.snippet,
        user_agent=parts.user_agent,
        url=request_url(parts)[:4000],
        headers=(parts.header or "")[:4000],
        body=(parts.body or "")[:4000],
        signature=match.rule_id,
        status_code=status_code,
    ).stamp()


def error_event(rule_id, rule_name, severity, detail, method="", path="", status_code=0, ip="", user_agent="", signature="", url=""):
    return Event(
        kind=KIND_ERROR,
        rule_id=rule_id,
        rule_name=rule_name,
        category="availability",
        severity=severity,
        action="logged",
        ip=ip,
        method=method,
        path=path,
        snippet=detail,
        user_agent=user_agent,
        url=url or path,
        status_code=status_code,
        signature=signature or rule_id,
    ).stamp()

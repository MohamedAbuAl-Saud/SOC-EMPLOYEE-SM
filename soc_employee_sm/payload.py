# SOC-EMPLOYEE-SM
# © 2026 Mohamed Abu Al-Saud Izzat. All rights reserved. @A_Y_TR
import html
import re
from dataclasses import dataclass
from urllib.parse import unquote_plus

MAX_DECODE_ROUNDS = 3
TARGET_NAMES = ("path", "query", "body", "cookie", "user_agent", "header")
_ENCODED_HINT = re.compile(r"%[0-9a-fA-F]{2}|&#|[&][a-zA-Z]+;|\+")
_CONTROL = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]")


@dataclass(frozen=True)
class RequestParts:
    method: str
    path: str
    query: str
    body: str
    cookie: str
    user_agent: str
    header: str
    content_length: int
    client_ip: str = ""

    def values(self, target):
        return {
            "path": (self.path,),
            "query": (self.query,),
            "body": (self.body,),
            "cookie": (self.cookie,),
            "user_agent": (self.user_agent,),
            "header": (self.header,),
        }[target]


def variants(value):
    if not value:
        return (value,)
    seen = [value]
    current = value
    for _ in range(MAX_DECODE_ROUNDS):
        if not _ENCODED_HINT.search(current):
            break
        decoded = html.unescape(unquote_plus(current))
        if decoded == current:
            break
        seen.append(decoded)
        current = decoded
    return tuple(seen)


def sanitize(text, limit):
    collapsed = _CONTROL.sub(lambda m: "\\x%02x" % ord(m.group(0)), text or "")
    collapsed = collapsed.replace("\r", "\\r").replace("\n", "\\n")
    if len(collapsed) > limit:
        return collapsed[:limit] + "..."
    return collapsed


def flatten_headers(headers):
    return " ".join("%s: %s" % (name, value) for name, value in headers)

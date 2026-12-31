# SOC-EMPLOYEE-SM
# © 2026 Mohamed Abu Al-Saud Izzat. All rights reserved. @A_Y_TR
import re
import threading
import time
from pathlib import Path

from .detector import Match
from .events import attack_event, error_event
from .payload import RequestParts, sanitize
from .pipeline import record

ACCESS = re.compile(r'^(?P<ip>\S+) \S+ \S+ \[(?P<ts>[^\]]+)\] "(?P<method>[A-Z]+) (?P<target>\S+)[^"]*" (?P<status>\d{3})')
AUTH_FAILURE = re.compile(r"(?:Failed password|Invalid user|authentication failure).*?from (?P<ip>\d{1,3}(?:\.\d{1,3}){3})", re.IGNORECASE)
ERROR_LINE = re.compile(r"\[(?:error|crit|alert|emerg)\].*?(?:\"(?P<request>[A-Z]+ [^\"]*)\")?", re.IGNORECASE)
CLIENT_IN_ERROR = re.compile(r"client: (?P<ip>[0-9a-fA-F.:]+)")


class LogWatcher:
    def __init__(self, settings, store, detector, clock=time.time):
        self.settings = settings
        self.store = store
        self.detector = detector
        self.clock = clock
        self.processed = 0
        self.matched = 0
        self.errors = 0
        self._thread = None
        self._stop = threading.Event()

    def sources(self):
        return [item.strip() for item in self.settings.log_sources.split(",") if item.strip()]

    def poll_once(self):
        created = []
        for path in self.sources():
            created.extend(self._read(path))
        return created

    def _read(self, path):
        file = Path(path)
        if not file.is_file():
            return []
        offset = self.store.log_offset(path)
        size = file.stat().st_size
        if size < offset:
            offset = 0
        created = []
        with file.open("r", encoding="utf-8", errors="replace") as handle:
            handle.seek(offset)
            lines = handle.readlines()[: self.settings.log_max_lines_per_poll]
            offset = handle.tell()
        for line in lines:
            self.processed += 1
            created.extend(self._handle_line(path, line.rstrip("\n")))
        self.store.set_log_offset(path, offset)
        return created

    def _handle_line(self, path, line):
        if not line.strip():
            return []
        match = ACCESS.match(line)
        if match:
            return self._handle_access(match)
        if AUTH_FAILURE.search(line):
            return self._handle_auth(line)
        if ERROR_LINE.search(line):
            return self._handle_error(line)
        return []

    def _handle_access(self, match):
        target = match.group("target")
        parts_path, _, query = target.partition("?")
        parts = RequestParts(
            method=match.group("method"),
            path=parts_path,
            query=query,
            body="",
            cookie="",
            user_agent="",
            header="",
            content_length=0,
            client_ip=match.group("ip"),
        )
        status = int(match.group("status"))
        created = []
        for hit in self.detector.inspect(parts):
            event = attack_event(hit, parts, "logged", status_code=status)
            event = _tag(event, "nginx-access")
            created.append(record(self._context(), event))
            self.matched += 1
        if status >= 500:
            event = error_event(
                "log-upstream-5xx",
                "Server log shows a 5xx response",
                "high",
                "%s %s answered %d according to the access log" % (parts.method, parts.path, status),
                method=parts.method,
                path=parts.path,
                status_code=status,
                ip=parts.client_ip,
                signature="log-upstream-5xx|%d|%s" % (status, parts.path),
            )
            created.append(record(self._context(), _tag(event, "nginx-access")))
            self.errors += 1
        return created

    def _handle_auth(self, line):
        found = AUTH_FAILURE.search(line)
        ip = found.group("ip") if found else ""
        event = error_event(
            "auth-failure",
            "Failed authentication on the host",
            "high",
            sanitize(line, self.settings.snippet_length),
            method="SSH",
            path="/auth",
            status_code=0,
            ip=ip,
            signature="auth-failure|%s" % ip,
        )
        self.errors += 1
        return [record(self._context(), _tag(event, "auth-log"))]

    def _handle_error(self, line):
        client = CLIENT_IN_ERROR.search(line)
        event = error_event(
            "server-log-error",
            "Server error log entry",
            "medium",
            sanitize(line, self.settings.snippet_length),
            method="",
            path="/",
            status_code=0,
            ip=client.group("ip") if client else "",
            signature="server-log-error|%s" % sanitize(line, 60),
        )
        self.errors += 1
        return [record(self._context(), _tag(event, "error-log"))]

    def _context(self):
        from .app import Context

        return self._ctx

    def attach(self, context):
        self._ctx = context
        return self

    def start(self):
        if not self.settings.log_watch_enabled:
            return
        if self._thread and self._thread.is_alive():
            return
        self._stop.clear()
        self._thread = threading.Thread(target=self._loop, name="logwatch", daemon=True)
        self._thread.start()

    def stop(self):
        self._stop.set()
        if self._thread:
            self._thread.join(timeout=5)

    def _loop(self):
        while not self._stop.is_set():
            try:
                self.poll_once()
            except Exception:
                pass
            self._stop.wait(self.settings.log_watch_interval_seconds)

    def state(self):
        return {
            "enabled": self.settings.log_watch_enabled,
            "sources": self.sources(),
            "processed": self.processed,
            "matched": self.matched,
            "errors": self.errors,
        }


def _tag(event, source):
    from dataclasses import replace

    return replace(event, category=event.category, snippet="[%s] %s" % (source, event.snippet)[:1000])

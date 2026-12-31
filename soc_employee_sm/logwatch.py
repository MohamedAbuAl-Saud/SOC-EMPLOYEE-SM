# SOC-EMPLOYEE-SM
# © 2026 Mohamed Abu Al-Saud Izzat. All rights reserved. @A_Y_TR
import re
import threading
import time
from pathlib import Path

from . import sources as source_parsers
from .detector import Match
from .events import attack_event, error_event
from .payload import RequestParts, sanitize
from .pipeline import record

ACCESS = re.compile(r'^(?P<ip>\S+) \S+ \S+ \[(?P<ts>[^\]]+)\] "(?P<method>[A-Z]+) (?P<target>\S+)[^"]*" (?P<status>\d{3})')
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
        self.skipped = 0
        self._thread = None
        self._stop = threading.Event()

    def sources(self):
        return [item.strip() for item in self.settings.log_sources.split(",") if item.strip()]

    def poll_once(self):
        created = []
        for path in self.sources():
            created.extend(self._read(path))
        if getattr(self.settings, "windows_events_enabled", False) and self.settings.windows_events_path:
            created.extend(self._read(self.settings.windows_events_path))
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
        kind = source_parsers.source_for(path)
        for line in lines:
            self.processed += 1
            created.extend(self._handle_line(path, line.rstrip("\n"), kind))
        self.store.set_log_offset(path, offset)
        return created

    def _handle_line(self, path, line, kind="linux"):
        if not line.strip():
            return []
        if kind != "windows" and source_parsers.looks_like_caddy(line) and getattr(self.settings, "log_format", "auto") in ("auto", "caddy"):
            return self._handle_caddy(line)
        if kind == "windows":
            return self._handle_windows(line)
        match = ACCESS.match(line)
        if match:
            return self._handle_access(match)
        structured = self._handle_structured(line, "host-log")
        if structured:
            return structured
        if ERROR_LINE.search(line):
            return self._handle_error(line)
        self.skipped += 1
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

    def _handle_caddy(self, line):
        parsed = source_parsers.parse_caddy(line)
        if not parsed:
            self.skipped += 1
            return []
        parts = RequestParts(
            method=parsed["method"],
            path=parsed["path"],
            query=parsed["query"],
            body="",
            cookie="",
            user_agent=parsed["user_agent"],
            header="",
            content_length=0,
            client_ip=parsed["ip"],
        )
        created = []
        for hit in self.detector.inspect(parts):
            created.append(record(self._context(), _tag(attack_event(hit, parts, "logged", status_code=parsed["status"]), "caddy-access")))
            self.matched += 1
        if parsed["status"] >= 500:
            event = error_event("log-upstream-5xx", "Server log shows a 5xx response", "high", "%s %s answered %d according to the access log" % (parts.method, parts.path, parsed["status"]), method=parts.method, path=parts.path, status_code=parsed["status"], ip=parts.client_ip, signature="log-upstream-5xx|%d|%s" % (parsed["status"], parts.path))
            created.append(record(self._context(), _tag(event, "caddy-access")))
            self.errors += 1
        return created

    def _handle_windows(self, line):
        parsed = source_parsers.parse_windows(line)
        if not parsed:
            return []
        event = error_event(
            parsed["rule_id"],
            parsed["name"],
            parsed["severity"],
            parsed["detail"],
            method="EVENT",
            path="/windows-security",
            status_code=parsed["event_id"],
            ip=parsed["ip"],
            signature="%s|%s|%s" % (parsed["rule_id"], parsed["user"], parsed["event_id"]),
        )
        self.matched += 1
        return [record(self._context(), _tag(event, "windows-events"))]

    def _handle_structured(self, line, kind):
        parsed = source_parsers.parse_linux(line)
        if not parsed:
            return []
        event = error_event(
            parsed["rule_id"],
            parsed["name"],
            parsed["severity"],
            parsed["detail"],
            method="HOST",
            path="/host-log",
            ip=parsed["ip"],
            signature="%s|%s" % (parsed["rule_id"], parsed["user"]),
        )
        self.matched += 1
        return [record(self._context(), _tag(event, kind))]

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

    def refresh(self, settings):
        self.settings = settings

    def state(self):
        files = self.sources()
        present = [path for path in files if Path(path).is_file()]
        windows_on = bool(getattr(self.settings, "windows_events_enabled", False))
        windows_path = getattr(self.settings, "windows_events_path", "")
        return {
            "enabled": self.settings.log_watch_enabled,
            "running": bool(self._thread and self._thread.is_alive()),
            "sources": files,
            "present": present,
            "missing": [path for path in files if path not in present],
            "windows_enabled": windows_on,
            "windows_path": windows_path,
            "windows_present": bool(windows_path and Path(windows_path).is_file()),
            "processed": self.processed,
            "matched": self.matched,
            "errors": self.errors,
            "skipped": self.skipped,
            "format": getattr(self.settings, "log_format", "auto"),
        }


def _tag(event, source):
    from dataclasses import replace

    return replace(event, category=event.category, snippet="[%s] %s" % (source, event.snippet)[:1000])

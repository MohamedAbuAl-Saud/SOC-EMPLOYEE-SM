# SOC-EMPLOYEE-SM
# © 2026 Mohamed Abu Al-Saud Izzat. All rights reserved. @A_Y_TR
import queue
import threading
import time
from datetime import datetime, timezone

import requests

KIND_LABEL = {"attack": "Attack event", "error": "Error event"}
PRODUCT = "SOC-EMPLOYEE-SM"
CREDIT = "\u00a9 2026 Mohamed Abu Al-Saud Izzat. All rights reserved. @A_Y_TR"


class TelegramTransport:
    def __init__(self, api_base, token, chat_id, timeout=10):
        self.api_base = api_base.rstrip("/")
        self.token = token
        self.chat_id = chat_id
        self.timeout = timeout

    def send(self, text):
        response = requests.post(
            "%s/bot%s/sendMessage" % (self.api_base, self.token),
            json={"chat_id": self.chat_id, "text": text, "disable_web_page_preview": True},
            timeout=self.timeout,
        )
        payload = response.json() if response.content else {}
        if not response.ok or not payload.get("ok"):
            raise RuntimeError("telegram rejected the message: %s" % payload.get("description", response.status_code))
        return payload.get("result", {})


class NullTransport:
    def send(self, text):
        raise RuntimeError("telegram is disabled")


def build_transport(settings):
    if not settings.telegram_enabled or not settings.telegram_bot_token or not settings.telegram_chat_id:
        return NullTransport()
    return TelegramTransport(settings.telegram_api_base, settings.telegram_bot_token, settings.telegram_chat_id)


class FakeTransport:
    def __init__(self, fail_times=0):
        self.messages = []
        self.attempts = 0
        self.fail_times = fail_times
        self._lock = threading.Lock()

    def send(self, text):
        with self._lock:
            self.attempts += 1
            if self.attempts <= self.fail_times:
                raise RuntimeError("transport failure %d" % self.attempts)
            self.messages.append(text)
        return {"message_id": len(self.messages)}


def format_alert(event, suppressed=0, analysis=None, ai_note=""):
    label = KIND_LABEL.get(event.kind, "EVENT")
    lines = [
        "%s \u00b7 %s: %s" % (PRODUCT, label, event.rule_name),
        "Rule: %s" % event.rule_id,
        "Severity: %s" % event.severity,
        "Client: %s" % (event.ip or "internal"),
        "Request: %s %s" % (event.method or "-", event.path or "-"),
    ]
    if event.query:
        lines.append("Query: %s" % event.query[:200])
    if event.snippet:
        lines.append("Detail: %s" % event.snippet)
    lines.append("Action: %s" % event.action)
    if event.status_code:
        lines.append("Status: %s" % event.status_code)
    lines.append("Time: %s" % local_stamp(event.ts))
    if suppressed:
        lines.append("+%d similar event(s) grouped since the last alert" % suppressed)
    lines.append("")
    lines.append(CREDIT)
    if analysis:
        lines.append("")
        lines.append("\U0001f916 AI analysis")
        lines.append(analysis)
    elif ai_note:
        lines.append("")
        lines.append("AI analysis is off: %s" % ai_note)
    return "\n".join(lines)


def local_stamp(value):
    try:
        moment = datetime.strptime(value, "%Y-%m-%d %H:%M:%S").replace(tzinfo=timezone.utc)
    except (TypeError, ValueError):
        return value or ""
    return moment.astimezone().strftime("%Y-%m-%d %H:%M:%S %Z")


class Notifier:
    def __init__(self, transport, throttle, enabled, min_severity, analyst=None, store=None, on_sent=None, history_limit=10, policy=None):
        self.transport = transport
        self.throttle = throttle
        self.enabled = enabled
        self.min_severity = min_severity
        self.analyst = analyst
        self.store = store
        self.on_sent = on_sent
        self.history_limit = history_limit
        self.policy = policy
        self.sent = 0
        self.failed = 0
        self.skipped = 0
        self.analysed = 0
        self._queue = queue.Queue(maxsize=1000)
        self._thread = None
        self._stop = threading.Event()
        self._lock = threading.Lock()

    def start(self):
        if self._thread and self._thread.is_alive():
            return
        self._stop.clear()
        self._thread = threading.Thread(target=self._run, name="notifier", daemon=True)
        self._thread.start()

    def stop(self, timeout=5):
        self._stop.set()
        self._queue.put(None)
        if self._thread:
            self._thread.join(timeout=timeout)

    def _run(self):
        while not self._stop.is_set():
            item = self._queue.get()
            if item is None:
                break
            event, suppressed = item
            analysis = self._analyse(event)
            if not self.enabled:
                continue
            note = ""
            if self.analyst is not None and analysis is None:
                note = self.analyst.status()["reason"] or "unavailable"
            text = format_alert(event, suppressed, analysis, note)
            try:
                self.transport.send(text)
                with self._lock:
                    self.sent += 1
                if self.on_sent:
                    self.on_sent(event)
            except Exception:
                with self._lock:
                    self.failed += 1

    def _analyse(self, event):
        if self.analyst is None or event.kind != "attack":
            return None
        history = ""
        if self.store is not None and event.ip:
            history = self.store.history_summary(event.ip, limit=self.history_limit)
        analysis = self.analyst.analyse(event, history)
        if analysis and self.store is not None and event.id:
            self.store.set_analysis(event.id, analysis)
        if analysis:
            with self._lock:
                self.analysed += 1
        return analysis

    def submit(self, event):
        if self.policy is not None and not self.policy.allows_event(event):
            with self._lock:
                self.skipped += 1
            return False
        if not _at_least(event.severity, self.min_severity):
            with self._lock:
                self.skipped += 1
            return False
        allowed, suppressed = self.throttle.allow(event.signature or event.rule_id)
        if not allowed:
            with self._lock:
                self.skipped += 1
            return False
        try:
            self._queue.put_nowait((event, suppressed))
            return True
        except queue.Full:
            with self._lock:
                self.failed += 1
            return False

    def flush(self, timeout=5):
        deadline = time.time() + timeout
        while time.time() < deadline:
            if self._queue.empty():
                time.sleep(0.05)
                if self._queue.empty():
                    return True
            time.sleep(0.05)
        return False

    def counters(self):
        with self._lock:
            return {"sent": self.sent, "failed": self.failed, "skipped": self.skipped, "analysed": self.analysed}


def _at_least(severity, floor):
    order = ("low", "medium", "high", "critical")
    try:
        return order.index(severity) >= order.index(floor)
    except ValueError:
        return True

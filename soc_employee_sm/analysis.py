# SOC-EMPLOYEE-SM
# © 2026 Mohamed Abu Al-Saud Izzat. All rights reserved. @A_Y_TR
import hashlib
import re
import threading
import time
from collections import OrderedDict
from concurrent.futures import ThreadPoolExecutor
from concurrent.futures import TimeoutError as FutureTimeout

SECRET = re.compile(r"AIza[0-9A-Za-z_\-]{10,}")
WHITESPACE = re.compile(r"\n{3,}")

PROMPT = """You are a security operations analyst writing for the owner of a small website.

Event data:
- rule: {rule_name} ({rule_id})
- category: {category}
- severity assigned by the rule engine: {severity}
- method and path: {method} {path}
- query: {query}
- client address: {ip}
- response status: {status}
- captured payload fragment: {snippet}
- action taken: {action}
- recent events from the same source in the last hour: {history}

Answer in English, in three sentences and no more than 70 words:
1. What the client was trying to do.
2. How serious it is for this site, given the evidence.
3. One concrete action the site owner should take next.

Use plain professional language, keep technical terms accurate, no markdown, no lists. If the evidence is weak, say so plainly."""


class Analyst:
    def __init__(self, settings, client=None, clock=time.time):
        self.settings = settings
        self.clock = clock
        self.client = client if client is not None else self._build_client()
        self.reason = ""
        self.calls = 0
        self.failures = 0
        self.hits = 0
        self._lock = threading.Lock()
        self._cache = OrderedDict()
        self._call_times = []
        self._executor = ThreadPoolExecutor(max_workers=2)
        if self.client is None and not self.reason:
            self.reason = self._missing_reason()

    def _missing_reason(self):
        if not self.settings.ai_enabled:
            return "AI analysis is switched off in .env"
        if not self.settings.gemini_api_key:
            return "no GEMINI_API_KEY in .env"
        return "the google-genai package is not installed"

    def _build_client(self):
        if not self.settings.ai_enabled or not self.settings.gemini_api_key:
            return None
        try:
            from google import genai
        except ImportError:
            return None
        try:
            return genai.Client(api_key=self.settings.gemini_api_key)
        except Exception:
            return None

    def available(self):
        return self.client is not None

    def status(self):
        with self._lock:
            calls = len([moment for moment in self._call_times if moment >= self.clock() - 3600])
            cached = len(self._cache)
        return {
            "enabled": self.available(),
            "reason": self.reason if not self.available() else "",
            "calls_last_hour": calls,
            "cached": cached,
            "failures": self.failures,
            "model": self.settings.gemini_model,
        }

    def analyse(self, event, history):
        if not self.available():
            return None
        key = self._cache_key(event)
        with self._lock:
            if key in self._cache:
                self._cache.move_to_end(key)
                self.hits += 1
                return self._cache[key]
        if not self._allow_call():
            return None
        prompt = PROMPT.format(
            rule_name=event.rule_name,
            rule_id=event.rule_id,
            category=event.category,
            severity=event.severity,
            method=event.method,
            path=event.path,
            query=(event.query or "-")[:300],
            ip=event.ip or "-",
            status=event.status_code or "-",
            snippet=event.snippet or "-",
            action=event.action,
            history=history or "none",
        )
        try:
            text = self._call(prompt)
        except Exception:
            with self._lock:
                self.failures += 1
            return None
        cleaned = self._clean(text)
        if not cleaned:
            return None
        with self._lock:
            self._cache[key] = cleaned
            while len(self._cache) > self.settings.ai_cache_size:
                self._cache.popitem(last=False)
        return cleaned

    def _cache_key(self, event):
        material = "|".join([event.rule_id, event.path, event.snippet, str(event.status_code)])
        return hashlib.sha256(material.encode("utf-8", "ignore")).hexdigest()

    def _allow_call(self):
        now = self.clock()
        with self._lock:
            self._call_times = [moment for moment in self._call_times if moment >= now - 3600]
            if len(self._call_times) >= self.settings.ai_max_calls_per_hour:
                return False
            self._call_times.append(now)
        return True

    def _call(self, prompt):
        future = self._executor.submit(self._generate, prompt)
        try:
            return future.result(timeout=self.settings.ai_timeout_seconds)
        except FutureTimeout:
            future.cancel()
            raise TimeoutError("gemini did not answer in time")

    def _generate(self, prompt):
        response = self.client.models.generate_content(
            model=self.settings.gemini_model,
            contents=prompt,
            config={"temperature": 0.2, "max_output_tokens": 400},
        )
        with self._lock:
            self.calls += 1
        return getattr(response, "text", "") or ""

    def _clean(self, text):
        text = SECRET.sub("[redacted]", text or "")
        text = text.replace("**", "").replace("```", "")
        text = WHITESPACE.sub("\n\n", text).strip()
        return text[:1200]

# SOC-EMPLOYEE-SM
# © 2026 Mohamed Abu Al-Saud Izzat. All rights reserved. @A_Y_TR
import threading
import time
from dataclasses import replace

import requests

from .events import error_event


class HealthMonitor:
    def __init__(self, settings, store, notifier, getter=None, clock=time.time):
        self.settings = settings
        self.store = store
        self.notifier = notifier
        self.getter = getter or self._http_get
        self.clock = clock
        self.failures = 0
        self.down = False
        self.last_check = None
        self.last_detail = ""
        self.last_status = 0
        self._thread = None
        self._stop = threading.Event()

    def _http_get(self):
        return requests.get(
            self.settings.upstream_url + self.settings.health_check_path,
            timeout=self.settings.health_check_timeout_seconds,
            allow_redirects=False,
        )

    def check_once(self):
        self.last_check = self.clock()
        try:
            response = self.getter()
            self.last_status = getattr(response, "status_code", 0)
            if self.last_status >= 500:
                self.failures += 1
                self.last_detail = "health check returned status %s" % self.last_status
            else:
                self.failures = 0
                self.last_detail = "status %s" % self.last_status
        except requests.Timeout:
            self.failures += 1
            self.last_detail = "health check timed out after %.0f seconds" % self.settings.health_check_timeout_seconds
        except requests.RequestException as error:
            self.failures += 1
            self.last_detail = "health check could not connect: %s" % str(error)[:160]
        return self._transition()

    def _transition(self):
        if not self.down and self.failures >= self.settings.health_failure_threshold:
            self.down = True
            return self._announce("site-down", "Monitored site is down", "critical", "error")
        if self.down and self.failures == 0:
            self.down = False
            return self._announce("site-recovered", "Monitored site is back up", "low", "info")
        return None

    def _announce(self, rule_id, name, severity, action):
        event = error_event(
            rule_id,
            name,
            severity,
            self.last_detail,
            method="GET",
            path=self.settings.health_check_path,
            status_code=self.last_status,
            ip="monitor",
            signature=rule_id,
        )
        event = replace(event, action=action)
        event_id = self.store.add(event)
        self.notifier.submit(replace(event, id=event_id))
        return replace(event, id=event_id)

    def state(self):
        return {
            "down": self.down,
            "failures": self.failures,
            "last_check": self.last_check,
            "detail": self.last_detail,
            "status": self.last_status,
        }

    def start(self):
        if not self.settings.health_check_enabled:
            return
        if self._thread and self._thread.is_alive():
            return
        self._stop.clear()
        self._thread = threading.Thread(target=self._loop, name="health", daemon=True)
        self._thread.start()

    def stop(self):
        self._stop.set()
        if self._thread:
            self._thread.join(timeout=5)

    def _loop(self):
        while not self._stop.is_set():
            try:
                self.check_once()
            except Exception:
                pass
            self._stop.wait(self.settings.health_check_interval_seconds)

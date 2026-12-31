# SOC-EMPLOYEE-SM
# © 2026 Mohamed Abu Al-Saud Izzat. All rights reserved. @A_Y_TR
import threading
import time

from .detector import Match


class SlidingWindow:
    def __init__(self, threshold, window_seconds, clock=time.time):
        self.threshold = int(threshold)
        self.window_seconds = int(window_seconds)
        self.clock = clock
        self._lock = threading.Lock()
        self._hits = {}

    def hit(self, key):
        now = self.clock()
        floor = now - self.window_seconds
        with self._lock:
            bucket = [moment for moment in self._hits.get(key, ()) if moment >= floor]
            bucket.append(now)
            self._hits[key] = bucket
            count = len(bucket)
        return count == self.threshold, count

    def count(self, key):
        now = self.clock()
        floor = now - self.window_seconds
        with self._lock:
            return len([moment for moment in self._hits.get(key, ()) if moment >= floor])

    def prune(self):
        now = self.clock()
        floor = now - self.window_seconds
        with self._lock:
            for key in list(self._hits):
                remaining = [moment for moment in self._hits[key] if moment >= floor]
                if remaining:
                    self._hits[key] = remaining
                else:
                    del self._hits[key]


class BehaviourGuard:
    def __init__(self, settings, clock=time.time):
        self.settings = settings
        self.login_paths = tuple(path.lower() for path in settings.login_paths)
        self.brute_force = SlidingWindow(settings.brute_force_threshold, settings.brute_force_window_seconds, clock)
        self.flood = SlidingWindow(settings.flood_threshold, settings.flood_window_seconds, clock)
        self.notfound = SlidingWindow(settings.notfound_threshold, settings.notfound_window_seconds, clock)

    def observe_request(self, parts):
        found = []
        triggered, count = self.flood.hit(parts.client_ip)
        if triggered:
            found.append(
                Match(
                    "request-flood",
                    "Request flood from one client",
                    "behaviour",
                    "medium",
                    "ip",
                    "%d requests in %d seconds" % (count, self.settings.flood_window_seconds),
                )
            )
        if parts.method == "POST" and parts.path.lower().rstrip("/") in self.login_paths:
            triggered, count = self.brute_force.hit(parts.client_ip)
            if triggered:
                found.append(
                    Match(
                        "brute-force-login",
                        "Login brute force",
                        "behaviour",
                        "high",
                        "ip",
                        "%d login attempts in %d seconds on %s" % (count, self.settings.brute_force_window_seconds, parts.path),
                    )
                )
        return found

    def observe_response(self, parts, status_code):
        if status_code != 404:
            return []
        triggered, count = self.notfound.hit(parts.client_ip)
        if triggered:
            return [
                Match(
                    "notfound-burst",
                    "Burst of not-found responses",
                    "behaviour",
                    "low",
                    "ip",
                    "%d responses with status 404 in %d seconds" % (count, self.settings.notfound_window_seconds),
                )
            ]
        return []

    def refresh(self):
        self.login_paths = tuple(path.lower() for path in self.settings.login_paths)
        self.brute_force = SlidingWindow(self.settings.brute_force_threshold, self.settings.brute_force_window_seconds, self.brute_force.clock)
        self.flood = SlidingWindow(self.settings.flood_threshold, self.settings.flood_window_seconds, self.flood.clock)
        self.notfound = SlidingWindow(self.settings.notfound_threshold, self.settings.notfound_window_seconds, self.notfound.clock)

    def prune(self):
        self.brute_force.prune()
        self.flood.prune()
        self.notfound.prune()

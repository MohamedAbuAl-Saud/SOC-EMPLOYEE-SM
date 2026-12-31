# SOC-EMPLOYEE-SM
# © 2026 Mohamed Abu Al-Saud Izzat. All rights reserved. @A_Y_TR
import threading
import time


class AlertThrottle:
    def __init__(self, cooldown_seconds, clock=time.time, max_per_hour=0):
        self.cooldown_seconds = int(cooldown_seconds)
        self.max_per_hour = int(max_per_hour)
        self.clock = clock
        self._lock = threading.Lock()
        self._state = {}
        self._sent = []

    def allow(self, key):
        now = self.clock()
        with self._lock:
            if self._over_ceiling(now):
                return False, 0
            entry = self._state.get(key)
            if entry is None:
                self._state[key] = {"last": now, "suppressed": 0}
                self._sent.append(now)
                return True, 0
            if now - entry["last"] >= self.cooldown_seconds:
                suppressed = entry["suppressed"]
                self._state[key] = {"last": now, "suppressed": 0}
                self._sent.append(now)
                return True, suppressed
            entry["suppressed"] += 1
            return False, entry["suppressed"]

    def _over_ceiling(self, now):
        self._sent = [moment for moment in self._sent if moment > now - 3600]
        return bool(self.max_per_hour) and len(self._sent) >= self.max_per_hour

    def sent_last_hour(self):
        now = self.clock()
        with self._lock:
            return len([moment for moment in self._sent if moment > now - 3600])

    def suppressed(self, key):
        with self._lock:
            entry = self._state.get(key)
            return entry["suppressed"] if entry else 0

    def reset(self, key=None):
        with self._lock:
            if key is None:
                self._state.clear()
                self._sent = []
            else:
                self._state.pop(key, None)

# SOC-EMPLOYEE-SM
# © 2026 Mohamed Abu Al-Saud Izzat. All rights reserved. @A_Y_TR
import threading
import time


class AlertThrottle:
    def __init__(self, cooldown_seconds, clock=time.time):
        self.cooldown_seconds = int(cooldown_seconds)
        self.clock = clock
        self._lock = threading.Lock()
        self._state = {}

    def allow(self, key):
        now = self.clock()
        with self._lock:
            entry = self._state.get(key)
            if entry is None:
                self._state[key] = {"last": now, "suppressed": 0}
                return True, 0
            if now - entry["last"] >= self.cooldown_seconds:
                suppressed = entry["suppressed"]
                self._state[key] = {"last": now, "suppressed": 0}
                return True, suppressed
            entry["suppressed"] += 1
            return False, entry["suppressed"]

    def suppressed(self, key):
        with self._lock:
            entry = self._state.get(key)
            return entry["suppressed"] if entry else 0

    def reset(self, key=None):
        with self._lock:
            if key is None:
                self._state.clear()
            else:
                self._state.pop(key, None)

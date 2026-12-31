# SOC-EMPLOYEE-SM
# © 2026 Mohamed Abu Al-Saud Izzat. All rights reserved. @A_Y_TR
import calendar
import time

from .blocklist import is_blockable


class ConsoleGuard:
    def __init__(self, settings, blocklist=None, audit=None, clock=time.time):
        self.settings = settings
        self.blocklist = blocklist
        self.audit = audit
        self.clock = clock
        self._state = {}

    def entry(self, ip):
        return self._state.setdefault(
            str(ip),
            {"failures": [], "locked_until": 0.0, "strikes": 0, "blocked_until": 0.0, "reason": "", "seen": 0.0},
        )

    def blocked(self, ip):
        now = self.clock()
        entry = self._state.get(str(ip))
        if entry and entry["blocked_until"] > now:
            return True
        if self.blocklist is not None:
            return self.blocklist.store.active_block(str(ip)) is not None
        return False

    def locked(self, ip):
        entry = self._state.get(str(ip))
        return bool(entry and entry["locked_until"] > self.clock())

    def block_seconds(self, ip):
        entry = self._state.get(str(ip))
        remaining = 0.0
        if entry:
            remaining = entry["blocked_until"] - self.clock()
        if remaining <= 0 and self.blocklist is not None:
            row = self.blocklist.store.active_block(str(ip))
            if row:
                remaining = _seconds_until(row["expires_at"], self.clock())
        return max(0, int(remaining))

    def lock_seconds(self, ip):
        entry = self._state.get(str(ip))
        if not entry:
            return 0
        return max(0, int(entry["locked_until"] - self.clock()))

    def attempts(self, ip):
        entry = self._state.get(str(ip))
        return len(entry["failures"]) if entry else 0

    def failure(self, ip, actor="", detail=""):
        now = self.clock()
        entry = self.entry(ip)
        entry["seen"] = now
        window = max(60, int(self.settings.console_lock_minutes) * 60)
        entry["failures"] = [stamp for stamp in entry["failures"] if now - stamp < window]
        entry["failures"].append(now)
        if len(entry["failures"]) < int(self.settings.console_lock_attempts):
            return {"attempts": len(entry["failures"]), "locked": False, "blocked": False, "seconds": 0}
        entry["failures"] = []
        entry["locked_until"] = now + int(self.settings.console_lock_minutes) * 60
        self._audit(
            "console.lock",
            ip,
            "locked for %d minutes after %d wrong passwords" % (self.settings.console_lock_minutes, self.settings.console_lock_attempts),
            ip,
        )
        return {
            "attempts": int(self.settings.console_lock_attempts),
            "locked": True,
            "blocked": False,
            "seconds": self.lock_seconds(ip),
        }

    def success(self, ip):
        entry = self._state.get(str(ip))
        if entry:
            entry["failures"] = []
            entry["strikes"] = 0
        return True

    def suspicion(self, ip, reason):
        if self.blocked(ip):
            return {"blocked": True, "strikes": 0, "seconds": self.block_seconds(ip)}
        entry = self.entry(ip)
        entry["strikes"] += 1
        entry["seen"] = self.clock()
        if entry["strikes"] < int(self.settings.console_suspicious_attempts):
            self._audit("console.suspicion", ip, reason, ip)
            return {"blocked": False, "strikes": entry["strikes"], "seconds": 0}
        return {"blocked": True, "strikes": entry["strikes"], "seconds": self.block(ip, reason, actor="console-guard")}

    def block(self, ip, reason, actor="console-guard"):
        minutes = int(self.settings.console_block_hours) * 60
        entry = self.entry(ip)
        entry["blocked_until"] = self.clock() + minutes * 60
        entry["reason"] = reason
        if self.blocklist is not None and is_blockable(ip):
            self.blocklist.block(ip, reason, actor=actor, minutes=minutes)
        self._audit("console.block", ip, "%s; %d hours" % (reason, self.settings.console_block_hours), ip)
        return self.block_seconds(ip)

    def clear(self, ip):
        self._state.pop(str(ip), None)

    def state(self):
        now = self.clock()
        rows = []
        for ip, entry in self._state.items():
            if entry["blocked_until"] > now:
                rows.append({"ip": ip, "kind": "blocked", "reason": entry["reason"], "minutes": int((entry["blocked_until"] - now) / 60)})
            elif entry["locked_until"] > now:
                rows.append({"ip": ip, "kind": "locked", "reason": "wrong password limit", "minutes": int((entry["locked_until"] - now) / 60)})
        return sorted(rows, key=lambda row: row["minutes"], reverse=True)

    def _audit(self, action, target, detail, ip):
        if self.audit is not None:
            self.audit.record("console-guard", action, target, detail, ip)


def _seconds_until(text, clock):
    try:
        moment = calendar.timegm(time.strptime(text, "%Y-%m-%d %H:%M:%S"))
    except (TypeError, ValueError):
        return 0
    return max(0, moment - clock())

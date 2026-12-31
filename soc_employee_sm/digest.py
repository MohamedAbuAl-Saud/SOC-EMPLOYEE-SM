# SOC-EMPLOYEE-SM
# © 2026 Mohamed Abu Al-Saud Izzat. All rights reserved. @A_Y_TR
import threading
import time
from datetime import datetime, timedelta, timezone

from . import texts


def parse_time(value):
    return datetime.strptime(value, "%Y-%m-%d %H:%M:%S").replace(tzinfo=timezone.utc)


class Digest:
    def __init__(self, settings, store, transport, clock=time.time):
        self.settings = settings
        self.store = store
        self.transport = transport
        self.clock = clock
        self.last_sent_date = ""
        self.sent = 0
        self.failed = 0
        self._thread = None
        self._stop = threading.Event()

    def due(self, now_local=None):
        now_local = now_local or datetime.now().astimezone()
        hour, minute = [int(part) for part in self.settings.digest_time.split(":")]
        target = now_local.replace(hour=hour, minute=minute, second=0, microsecond=0)
        return now_local >= target and self.last_sent_date != now_local.strftime("%Y-%m-%d")

    def build(self, now_local=None):
        now_local = now_local or datetime.now().astimezone()
        since = (datetime.now(timezone.utc) - timedelta(hours=24)).strftime("%Y-%m-%d %H:%M:%S")
        data = self.store.digest_data(since)
        attacks = data["totals"].get("attack", 0)
        errors = data["totals"].get("error", 0)
        open_total = sum(data["open"].values())
        lines = [
            "SOC-EMPLOYEE-SM \u00b7 daily digest \u2014 last 24 hours (%s)" % now_local.strftime("%Y-%m-%d"),
            "\u00a9 2026 Mohamed Abu Al-Saud Izzat. All rights reserved. @A_Y_TR",
            "We recorded %d events: %d attacks and %d errors." % (attacks + errors, attacks, errors),
        ]
        if data["blocked"]:
            lines.append("%d requests were blocked before they reached the site." % data["blocked"])
        if open_total:
            lines.append("%s still open and waiting for your decision." % texts.count_phrase(open_total))
        else:
            lines.append("No incidents are open right now.")
        if data["top"]:
            lines.append("")
            lines.append("Most important incidents:")
            for position, incident in enumerate(data["top"], 1):
                lines.append(
                    "%d. %s \u2014 %s severity, source %s, %s"
                    % (
                        position,
                        incident["title"],
                        incident["severity"],
                        incident["country"] or incident["ip"] or "internal",
                        texts.count_phrase(incident["count"], "event"),
                    )
                )
        down, seconds = downtime(data["availability"], now_local)
        lines.append("")
        if down:
            lines.append("The site was unavailable %d time(s) today, for about %d minutes in total." % (down, max(1, seconds // 60)))
        else:
            lines.append("The site stayed up all day with no interruption.")
        if errors:
            lines.append("%d server-side errors were recorded and deserve a look at the application log." % errors)
        if data.get("log_events"):
            lines.append("%d findings came from the server's own logs rather than proxied traffic." % data["log_events"])
        lines.append("")
        lines.append("\u00a9 2026 Mohamed Abu Al-Saud Izzat. All rights reserved. @A_Y_TR")
        return "\n".join(lines)

    def send(self, now_local=None):
        now_local = now_local or datetime.now().astimezone()
        text = self.build(now_local)
        try:
            self.transport.send(text)
            self.sent += 1
            self.last_sent_date = now_local.strftime("%Y-%m-%d")
            return text
        except Exception:
            self.failed += 1
            return None

    def run_if_due(self, now_local=None):
        if not self.settings.digest_enabled:
            return None
        now_local = now_local or datetime.now().astimezone()
        if not self.due(now_local):
            return None
        return self.send(now_local)

    def start(self):
        if not self.settings.digest_enabled:
            return
        if self._thread and self._thread.is_alive():
            return
        self._stop.clear()
        self._thread = threading.Thread(target=self._loop, name="digest", daemon=True)
        self._thread.start()

    def stop(self):
        self._stop.set()
        if self._thread:
            self._thread.join(timeout=5)

    def _loop(self):
        while not self._stop.is_set():
            try:
                self.run_if_due()
            except Exception:
                pass
            self._stop.wait(60)


def downtime(rows, now_local):
    starts = []
    total = 0.0
    for row in rows:
        moment = parse_time(row["ts"])
        if row["rule_id"] == "site-down":
            starts.append(moment)
        elif row["rule_id"] == "site-recovered" and starts:
            total += (moment - starts.pop()).total_seconds()
    for start in starts:
        total += (datetime.now(timezone.utc) - start).total_seconds()
    return len([row for row in rows if row["rule_id"] == "site-down"]), int(total)

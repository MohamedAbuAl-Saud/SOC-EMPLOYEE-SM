# SOC-EMPLOYEE-SM
# © 2026 Mohamed Abu Al-Saud Izzat. All rights reserved. @A_Y_TR
import sqlite3
from contextlib import closing
from datetime import datetime, timedelta, timezone
from pathlib import Path

SEVERITY_RANK = {"low": 0, "medium": 1, "high": 2, "critical": 3}

SCHEMA = """
CREATE TABLE IF NOT EXISTS events (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    ts TEXT NOT NULL,
    kind TEXT NOT NULL,
    ip TEXT NOT NULL,
    method TEXT NOT NULL,
    path TEXT NOT NULL,
    query TEXT NOT NULL DEFAULT '',
    rule_id TEXT NOT NULL,
    rule_name TEXT NOT NULL,
    category TEXT NOT NULL,
    severity TEXT NOT NULL,
    action TEXT NOT NULL,
    status_code INTEGER NOT NULL DEFAULT 0,
    target TEXT NOT NULL DEFAULT '',
    snippet TEXT NOT NULL DEFAULT '',
    user_agent TEXT NOT NULL DEFAULT '',
    url TEXT NOT NULL DEFAULT '',
    headers TEXT NOT NULL DEFAULT '',
    body TEXT NOT NULL DEFAULT '',
    packet TEXT NOT NULL DEFAULT '',
    source TEXT NOT NULL DEFAULT '',
    signature TEXT NOT NULL DEFAULT '',
    analysis TEXT NOT NULL DEFAULT '',
    incident_id INTEGER NOT NULL DEFAULT 0,
    notified INTEGER NOT NULL DEFAULT 0
);
CREATE INDEX IF NOT EXISTS idx_events_ts ON events(ts);
CREATE INDEX IF NOT EXISTS idx_events_kind ON events(kind);
CREATE INDEX IF NOT EXISTS idx_events_rule ON events(rule_id);
CREATE INDEX IF NOT EXISTS idx_events_ip ON events(ip);
CREATE INDEX IF NOT EXISTS idx_events_incident ON events(incident_id);
CREATE TABLE IF NOT EXISTS incidents (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    opened_at TEXT NOT NULL,
    updated_at TEXT NOT NULL,
    state TEXT NOT NULL DEFAULT 'open',
    severity TEXT NOT NULL,
    kind TEXT NOT NULL,
    rule_id TEXT NOT NULL,
    rule_name TEXT NOT NULL,
    category TEXT NOT NULL,
    ip TEXT NOT NULL DEFAULT '',
    path TEXT NOT NULL DEFAULT '',
    group_key TEXT NOT NULL,
    title TEXT NOT NULL,
    count INTEGER NOT NULL DEFAULT 1,
    last_event_id INTEGER NOT NULL DEFAULT 0,
    handled_at TEXT NOT NULL DEFAULT '',
    escalated INTEGER NOT NULL DEFAULT 0,
    escalation_reason TEXT NOT NULL DEFAULT ''
);
CREATE INDEX IF NOT EXISTS idx_incidents_state ON incidents(state, severity);
CREATE INDEX IF NOT EXISTS idx_incidents_group ON incidents(group_key, updated_at);
CREATE TABLE IF NOT EXISTS accounts (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    username TEXT NOT NULL UNIQUE,
    password_hash TEXT NOT NULL,
    role TEXT NOT NULL,
    active INTEGER NOT NULL DEFAULT 1,
    created_at TEXT NOT NULL DEFAULT '',
    last_login TEXT NOT NULL DEFAULT ''
);
CREATE TABLE IF NOT EXISTS audit (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    ts TEXT NOT NULL,
    actor TEXT NOT NULL,
    action TEXT NOT NULL,
    target TEXT NOT NULL DEFAULT '',
    detail TEXT NOT NULL DEFAULT '',
    ip TEXT NOT NULL DEFAULT ''
);
CREATE TABLE IF NOT EXISTS rule_switches (
    rule_id TEXT PRIMARY KEY,
    enabled INTEGER NOT NULL DEFAULT 1,
    updated_at TEXT NOT NULL DEFAULT '',
    updated_by TEXT NOT NULL DEFAULT ''
);
CREATE TABLE IF NOT EXISTS settings_overrides (
    key TEXT PRIMARY KEY,
    value TEXT NOT NULL,
    updated_at TEXT NOT NULL DEFAULT '',
    updated_by TEXT NOT NULL DEFAULT ''
);
CREATE TABLE IF NOT EXISTS incident_findings (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    incident_id INTEGER NOT NULL,
    stage TEXT NOT NULL,
    analyst TEXT NOT NULL,
    verdict TEXT NOT NULL,
    score INTEGER NOT NULL,
    detail TEXT NOT NULL DEFAULT '',
    created_at TEXT NOT NULL DEFAULT ''
);
CREATE INDEX IF NOT EXISTS idx_findings_incident ON incident_findings(incident_id);
CREATE TABLE IF NOT EXISTS blocks (
    ip TEXT PRIMARY KEY,
    blocked_at TEXT NOT NULL,
    expires_at TEXT NOT NULL,
    reason TEXT NOT NULL DEFAULT '',
    actor TEXT NOT NULL DEFAULT '',
    active INTEGER NOT NULL DEFAULT 1
);
CREATE TABLE IF NOT EXISTS log_offsets (
    path TEXT PRIMARY KEY,
    offset INTEGER NOT NULL DEFAULT 0,
    updated_at TEXT NOT NULL DEFAULT ''
);
CREATE TABLE IF NOT EXISTS geo (
    ip TEXT PRIMARY KEY,
    country TEXT NOT NULL DEFAULT '',
    code TEXT NOT NULL DEFAULT '',
    checked_at TEXT NOT NULL DEFAULT ''
);
"""

COLUMNS = (
    "ts",
    "kind",
    "ip",
    "method",
    "path",
    "query",
    "rule_id",
    "rule_name",
    "category",
    "severity",
    "action",
    "status_code",
    "target",
    "snippet",
    "user_agent",
    "url",
    "headers",
    "body",
    "packet",
    "source",
    "signature",
    "incident_id",
)


def now_text():
    return datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S")


class Store:
    def __init__(self, path):
        self.path = str(path)
        folder = Path(self.path).parent
        if str(folder) not in ("", "."):
            folder.mkdir(parents=True, exist_ok=True)
        with closing(self._connect()) as connection:
            connection.executescript(SCHEMA)
            columns = {row["name"] for row in connection.execute("PRAGMA table_info(events)").fetchall()}
            for name, definition in (
                ("analysis", "TEXT NOT NULL DEFAULT ''"),
                ("incident_id", "INTEGER NOT NULL DEFAULT 0"),
                ("url", "TEXT NOT NULL DEFAULT ''"),
                ("headers", "TEXT NOT NULL DEFAULT ''"),
                ("body", "TEXT NOT NULL DEFAULT ''"),
                ("packet", "TEXT NOT NULL DEFAULT ''"),
                ("source", "TEXT NOT NULL DEFAULT ''"),
            ):
                if name not in columns:
                    connection.execute("ALTER TABLE events ADD COLUMN %s %s" % (name, definition))
            connection.commit()

    def _connect(self):
        connection = sqlite3.connect(self.path, timeout=10)
        connection.row_factory = sqlite3.Row
        connection.execute("PRAGMA journal_mode=WAL")
        connection.execute("PRAGMA synchronous=NORMAL")
        return connection

    def add(self, event):
        values = tuple(getattr(event, name) for name in COLUMNS)
        placeholders = ", ".join("?" for _ in COLUMNS)
        with closing(self._connect()) as connection:
            cursor = connection.execute(
                "INSERT INTO events (%s) VALUES (%s)" % (", ".join(COLUMNS), placeholders),
                values,
            )
            connection.commit()
            return cursor.lastrowid

    def set_status(self, event_ids, status_code):
        if not event_ids:
            return
        marks = ", ".join("?" for _ in event_ids)
        with closing(self._connect()) as connection:
            connection.execute(
                "UPDATE events SET status_code = ? WHERE id IN (%s)" % marks,
                (status_code, *event_ids),
            )
            connection.commit()

    def mark_notified(self, event_id):
        with closing(self._connect()) as connection:
            connection.execute("UPDATE events SET notified = 1 WHERE id = ?", (event_id,))
            connection.commit()

    def set_analysis(self, event_id, text):
        with closing(self._connect()) as connection:
            connection.execute("UPDATE events SET analysis = ? WHERE id = ?", (text, event_id))
            connection.commit()

    def set_incident(self, event_id, incident_id):
        with closing(self._connect()) as connection:
            connection.execute("UPDATE events SET incident_id = ? WHERE id = ?", (incident_id, event_id))
            connection.commit()

    def get(self, event_id):
        with closing(self._connect()) as connection:
            row = connection.execute("SELECT * FROM events WHERE id = ?", (event_id,)).fetchone()
            if not row:
                return None
            record = dict(row)
            if record["incident_id"]:
                incident = connection.execute("SELECT id, state, severity, count FROM incidents WHERE id = ?", (record["incident_id"],)).fetchone()
                record["incident"] = dict(incident) if incident else None
            else:
                record["incident"] = None
            return record

    def search(self, kind=None, rule_id=None, severity=None, action=None, ip=None, text=None, hours=24, limit=50, offset=0):
        clauses = ["ts >= datetime('now', ?)"]
        params = ["-%d hours" % int(hours)]
        for column, value in (("kind", kind), ("rule_id", rule_id), ("severity", severity), ("action", action), ("ip", ip)):
            if value:
                clauses.append("%s = ?" % column)
                params.append(value)
        if text:
            clauses.append("(path LIKE ? OR snippet LIKE ? OR user_agent LIKE ? OR ip LIKE ?)")
            like = "%" + text + "%"
            params.extend([like, like, like, like])
        where = " AND ".join(clauses)
        with closing(self._connect()) as connection:
            rows = connection.execute(
                "SELECT * FROM events WHERE %s ORDER BY id DESC LIMIT ? OFFSET ?" % where,
                (*params, int(limit), int(offset)),
            ).fetchall()
            total = connection.execute("SELECT COUNT(*) FROM events WHERE %s" % where, params).fetchone()[0]
            return [dict(row) for row in rows], total

    def stats(self, hours=24):
        window = "-%d hours" % int(hours)
        with closing(self._connect()) as connection:
            per_rule = connection.execute(
                "SELECT rule_id, rule_name, kind, severity, COUNT(*) AS total FROM events "
                "WHERE ts >= datetime('now', ?) GROUP BY rule_id ORDER BY total DESC LIMIT 20",
                (window,),
            ).fetchall()
            per_ip = connection.execute(
                "SELECT ip, COUNT(*) AS total FROM events WHERE ts >= datetime('now', ?) "
                "GROUP BY ip ORDER BY total DESC LIMIT 10",
                (window,),
            ).fetchall()
            totals = connection.execute(
                "SELECT kind, COUNT(*) AS total FROM events WHERE ts >= datetime('now', ?) GROUP BY kind",
                (window,),
            ).fetchall()
            blocked = connection.execute(
                "SELECT COUNT(*) FROM events WHERE ts >= datetime('now', ?) AND action = 'blocked'",
                (window,),
            ).fetchone()[0]
        return {
            "per_rule": [dict(row) for row in per_rule],
            "per_ip": [dict(row) for row in per_ip],
            "totals": {row["kind"]: row["total"] for row in totals},
            "blocked": blocked,
        }

    def distinct(self, column, hours=168):
        allowed = {"rule_id", "severity", "action", "kind", "ip"}
        if column not in allowed:
            raise ValueError("unsupported column %s" % column)
        with closing(self._connect()) as connection:
            rows = connection.execute(
                "SELECT DISTINCT %s AS value FROM events WHERE ts >= datetime('now', ?) ORDER BY 1" % column,
                ("-%d hours" % int(hours),),
            ).fetchall()
            return [row["value"] for row in rows if row["value"] != ""]

    def history_summary(self, ip, limit=10, hours=1):
        with closing(self._connect()) as connection:
            rows = connection.execute(
                "SELECT rule_name, path, COUNT(*) AS total FROM events "
                "WHERE ip = ? AND ts >= datetime('now', ?) GROUP BY rule_id, path ORDER BY total DESC LIMIT ?",
                (ip, "-%d hours" % int(hours), int(limit)),
            ).fetchall()
        if not rows:
            return "none"
        return "; ".join("%s x%d (%s)" % (row["rule_name"], row["total"], row["path"]) for row in rows)

    def delete_event(self, event_id):
        with closing(self._connect()) as connection:
            cursor = connection.execute("DELETE FROM events WHERE id = ?", (int(event_id),))
            connection.commit()
            return cursor.rowcount

    def delete_incident(self, incident_id):
        with closing(self._connect()) as connection:
            connection.execute("DELETE FROM incident_findings WHERE incident_id = ?", (int(incident_id),))
            connection.execute("DELETE FROM events WHERE incident_id = ?", (int(incident_id),))
            cursor = connection.execute("DELETE FROM incidents WHERE id = ?", (int(incident_id),))
            connection.commit()
            return cursor.rowcount

    def attach_incident(self, event, window_minutes=30):
        key = group_key(event)
        with closing(self._connect()) as connection:
            row = connection.execute(
                "SELECT id, severity, count FROM incidents WHERE group_key = ? AND state = 'open' "
                "AND updated_at >= datetime(?, ?) ORDER BY id DESC LIMIT 1",
                (key, event.ts, "-%d minutes" % int(window_minutes)),
            ).fetchone()
            if row:
                severity = event.severity if SEVERITY_RANK.get(event.severity, 0) > SEVERITY_RANK.get(row["severity"], 0) else row["severity"]
                connection.execute(
                    "UPDATE incidents SET updated_at = ?, count = count + 1, severity = ?, last_event_id = ?, "
                    "path = CASE WHEN path = '' THEN ? ELSE path END WHERE id = ?",
                    (event.ts, severity, event.id, event.path, row["id"]),
                )
                connection.commit()
                return row["id"], False
            cursor = connection.execute(
                "INSERT INTO incidents (opened_at, updated_at, state, severity, kind, rule_id, rule_name, category, ip, path, group_key, title, count, last_event_id) "
                "VALUES (?, ?, 'open', ?, ?, ?, ?, ?, ?, ?, ?, ?, 1, ?)",
                (
                    event.ts,
                    event.ts,
                    event.severity,
                    event.kind,
                    event.rule_id,
                    event.rule_name,
                    event.category,
                    event.ip,
                    event.path,
                    key,
                    event.rule_name,
                    event.id,
                ),
            )
            connection.commit()
            return cursor.lastrowid, True

    def set_escalation(self, incident_id, escalated, reason):
        with closing(self._connect()) as connection:
            connection.execute(
                "UPDATE incidents SET escalated = ?, escalation_reason = ? WHERE id = ?",
                (1 if escalated else 0, reason, incident_id),
            )
            connection.commit()

    def auto_close(self, minutes):
        with closing(self._connect()) as connection:
            cursor = connection.execute(
                "UPDATE incidents SET state = 'ignored', handled_at = ? WHERE state = 'open' AND escalated = 0 "
                "AND updated_at < datetime('now', ?)",
                (now_text(), "-%d minutes" % int(minutes)),
            )
            connection.commit()
            return cursor.rowcount

    def incidents(self, state="open", hours=168, limit=50, offset=0):
        clauses = ["updated_at >= datetime('now', ?)"]
        params = ["-%d hours" % int(hours)]
        if state and state != "all":
            clauses.append("state = ?")
            params.append(state)
        where = " AND ".join(clauses)
        with closing(self._connect()) as connection:
            rows = connection.execute(
                "SELECT i.*, g.country AS country, g.code AS country_code FROM incidents i "
                "LEFT JOIN geo g ON g.ip = i.ip WHERE %s "
                "ORDER BY CASE i.severity WHEN 'critical' THEN 0 WHEN 'high' THEN 1 WHEN 'medium' THEN 2 ELSE 3 END, "
                "i.updated_at DESC LIMIT ? OFFSET ?" % where,
                (*params, int(limit), int(offset)),
            ).fetchall()
            total = connection.execute("SELECT COUNT(*) FROM incidents WHERE %s" % where, params).fetchone()[0]
            return [dict(row) for row in rows], total

    def incident(self, incident_id):
        with closing(self._connect()) as connection:
            row = connection.execute(
                "SELECT i.*, g.country AS country, g.code AS country_code FROM incidents i "
                "LEFT JOIN geo g ON g.ip = i.ip WHERE i.id = ?",
                (incident_id,),
            ).fetchone()
            return dict(row) if row else None

    def events_for_ip(self, ip, hours=168, limit=200):
        with closing(self._connect()) as connection:
            rows = connection.execute(
                "SELECT * FROM events WHERE ip = ? AND ts >= datetime('now', ?) ORDER BY id DESC LIMIT ?",
                (ip, "-%d hours" % int(hours), int(limit)),
            ).fetchall()
            return [dict(row) for row in rows]

    def incident_events(self, incident_id, limit=200):
        with closing(self._connect()) as connection:
            rows = connection.execute(
                "SELECT * FROM events WHERE incident_id = ? ORDER BY id ASC LIMIT ?",
                (incident_id, int(limit)),
            ).fetchall()
            return [dict(row) for row in rows]

    def set_incident_state(self, incident_id, state):
        if state not in ("open", "handled", "ignored"):
            raise ValueError("unsupported incident state %s" % state)
        with closing(self._connect()) as connection:
            connection.execute(
                "UPDATE incidents SET state = ?, handled_at = ? WHERE id = ?",
                (state, now_text() if state != "open" else "", incident_id),
            )
            connection.commit()

    def open_incident_counts(self, hours=168):
        with closing(self._connect()) as connection:
            rows = connection.execute(
                "SELECT severity, COUNT(*) AS total FROM incidents WHERE state = 'open' "
                "AND updated_at >= datetime('now', ?) GROUP BY severity",
                ("-%d hours" % int(hours),),
            ).fetchall()
        counts = {name: 0 for name in SEVERITY_RANK}
        for row in rows:
            counts[row["severity"]] = row["total"]
        return counts

    def geo(self, ip):
        with closing(self._connect()) as connection:
            row = connection.execute("SELECT country, code FROM geo WHERE ip = ?", (ip,)).fetchone()
            return (row["country"], row["code"]) if row else None

    def set_geo(self, ip, country, code, moment):
        with closing(self._connect()) as connection:
            connection.execute(
                "INSERT INTO geo (ip, country, code, checked_at) VALUES (?, ?, ?, ?) "
                "ON CONFLICT(ip) DO UPDATE SET country = excluded.country, code = excluded.code, checked_at = excluded.checked_at",
                (ip, country, code, str(moment)),
            )
            connection.commit()

    def digest_data(self, since):
        with closing(self._connect()) as connection:
            totals = connection.execute(
                "SELECT kind, COUNT(*) AS total FROM events WHERE ts >= ? GROUP BY kind", (since,)
            ).fetchall()
            blocked = connection.execute(
                "SELECT COUNT(*) FROM events WHERE ts >= ? AND action = 'blocked'", (since,)
            ).fetchone()[0]
            open_counts = connection.execute(
                "SELECT severity, COUNT(*) AS total FROM incidents WHERE state = 'open' AND updated_at >= ? GROUP BY severity",
                (since,),
            ).fetchall()
            top = connection.execute(
                "SELECT i.*, g.country AS country FROM incidents i LEFT JOIN geo g ON g.ip = i.ip "
                "WHERE i.updated_at >= ? ORDER BY CASE i.severity WHEN 'critical' THEN 0 WHEN 'high' THEN 1 "
                "WHEN 'medium' THEN 2 ELSE 3 END, i.count DESC LIMIT 5",
                (since,),
            ).fetchall()
            availability = connection.execute(
                "SELECT ts, rule_id FROM events WHERE ts >= ? AND rule_id IN ('site-down', 'site-recovered') ORDER BY id ASC",
                (since,),
            ).fetchall()
            errors = connection.execute(
                "SELECT COUNT(*) FROM events WHERE ts >= ? AND kind = 'error'", (since,)
            ).fetchone()[0]
            log_events = connection.execute(
                "SELECT COUNT(*) FROM events WHERE ts >= ? AND (snippet LIKE '[nginx-access]%' OR snippet LIKE '[auth-log]%' OR snippet LIKE '[error-log]%')",
                (since,),
            ).fetchone()[0]
        return {
            "totals": {row["kind"]: row["total"] for row in totals},
            "blocked": blocked,
            "open": {row["severity"]: row["total"] for row in open_counts},
            "top": [dict(row) for row in top],
            "availability": [dict(row) for row in availability],
            "errors": errors,
            "log_events": log_events,
        }

    def add_block(self, ip, reason, actor, minutes):
        moment = datetime.now(timezone.utc)
        expires = moment + timedelta(minutes=int(minutes))
        with closing(self._connect()) as connection:
            connection.execute(
                "INSERT INTO blocks (ip, blocked_at, expires_at, reason, actor, active) VALUES (?, ?, ?, ?, ?, 1) "
                "ON CONFLICT(ip) DO UPDATE SET blocked_at = excluded.blocked_at, expires_at = excluded.expires_at, "
                "reason = excluded.reason, actor = excluded.actor, active = 1",
                (
                    ip,
                    moment.strftime("%Y-%m-%d %H:%M:%S"),
                    expires.strftime("%Y-%m-%d %H:%M:%S"),
                    reason,
                    actor,
                ),
            )
            connection.commit()

    def active_blocks(self):
        with closing(self._connect()) as connection:
            rows = connection.execute(
                "SELECT * FROM blocks WHERE active = 1 AND expires_at > datetime('now') ORDER BY blocked_at DESC"
            ).fetchall()
            return [dict(row) for row in rows]

    def active_block(self, ip):
        with closing(self._connect()) as connection:
            row = connection.execute(
                "SELECT * FROM blocks WHERE ip = ? AND active = 1 AND expires_at > datetime('now')", (ip,)
            ).fetchone()
            return dict(row) if row else None

    def remove_block(self, ip):
        with closing(self._connect()) as connection:
            cursor = connection.execute("UPDATE blocks SET active = 0 WHERE ip = ? AND active = 1", (ip,))
            connection.commit()
            return cursor.rowcount

    def expire_blocks(self):
        with closing(self._connect()) as connection:
            cursor = connection.execute("UPDATE blocks SET active = 0 WHERE active = 1 AND expires_at <= datetime('now')")
            connection.commit()
            return cursor.rowcount

    def escalated_incidents_for(self, ip, hours=24):
        with closing(self._connect()) as connection:
            return connection.execute(
                "SELECT COUNT(*) FROM incidents WHERE ip = ? AND escalated = 1 AND updated_at >= datetime('now', ?)",
                (ip, "-%d hours" % int(hours)),
            ).fetchone()[0]

    def latest_event_ts(self):
        with closing(self._connect()) as connection:
            row = connection.execute("SELECT ts FROM events ORDER BY id DESC LIMIT 1").fetchone()
            return row["ts"] if row else ""

    def log_offset(self, path):
        with closing(self._connect()) as connection:
            row = connection.execute("SELECT offset FROM log_offsets WHERE path = ?", (path,)).fetchone()
            return int(row["offset"]) if row else 0

    def set_log_offset(self, path, offset):
        with closing(self._connect()) as connection:
            connection.execute(
                "INSERT INTO log_offsets (path, offset, updated_at) VALUES (?, ?, ?) "
                "ON CONFLICT(path) DO UPDATE SET offset = excluded.offset, updated_at = excluded.updated_at",
                (path, int(offset), now_text()),
            )
            connection.commit()

    def account_count(self):
        with closing(self._connect()) as connection:
            return connection.execute("SELECT COUNT(*) FROM accounts").fetchone()[0]

    def account(self, username):
        with closing(self._connect()) as connection:
            row = connection.execute("SELECT * FROM accounts WHERE username = ?", (username,)).fetchone()
            return dict(row) if row else None

    def accounts(self):
        with closing(self._connect()) as connection:
            rows = connection.execute("SELECT username, role, active, created_at, last_login FROM accounts ORDER BY id").fetchall()
            return [dict(row) for row in rows]

    def create_account(self, username, password_hash, role):
        with closing(self._connect()) as connection:
            connection.execute(
                "INSERT INTO accounts (username, password_hash, role, active, created_at) VALUES (?, ?, ?, 1, ?)",
                (username, password_hash, role, now_text()),
            )
            connection.commit()

    def set_password(self, username, password_hash):
        with closing(self._connect()) as connection:
            connection.execute("UPDATE accounts SET password_hash = ? WHERE username = ?", (password_hash, username))
            connection.commit()

    def set_account_active(self, username, active):
        with closing(self._connect()) as connection:
            connection.execute("UPDATE accounts SET active = ? WHERE username = ?", (active, username))
            connection.commit()

    def touch_login(self, username, moment):
        with closing(self._connect()) as connection:
            connection.execute("UPDATE accounts SET last_login = ? WHERE username = ?", (moment, username))
            connection.commit()

    def add_audit(self, entry):
        with closing(self._connect()) as connection:
            connection.execute(
                "INSERT INTO audit (ts, actor, action, target, detail, ip) VALUES (?, ?, ?, ?, ?, ?)",
                (entry["ts"], entry["actor"], entry["action"], entry["target"], entry["detail"], entry["ip"]),
            )
            connection.commit()

    def audit_entries(self, limit=200, actor=None, action=None):
        clauses = []
        params = []
        if actor:
            clauses.append("actor = ?")
            params.append(actor)
        if action:
            clauses.append("action = ?")
            params.append(action)
        where = (" WHERE " + " AND ".join(clauses)) if clauses else ""
        with closing(self._connect()) as connection:
            rows = connection.execute(
                "SELECT * FROM audit%s ORDER BY id DESC LIMIT ?" % where, (*params, int(limit))
            ).fetchall()
            return [dict(row) for row in rows]

    def disabled_rules(self):
        with closing(self._connect()) as connection:
            rows = connection.execute("SELECT rule_id FROM rule_switches WHERE enabled = 0").fetchall()
            return {row["rule_id"] for row in rows}

    def set_rule_enabled(self, rule_id, enabled, actor):
        with closing(self._connect()) as connection:
            connection.execute(
                "INSERT INTO rule_switches (rule_id, enabled, updated_at, updated_by) VALUES (?, ?, ?, ?) "
                "ON CONFLICT(rule_id) DO UPDATE SET enabled = excluded.enabled, updated_at = excluded.updated_at, updated_by = excluded.updated_by",
                (rule_id, 1 if enabled else 0, now_text(), actor or ""),
            )
            connection.commit()

    def settings_overrides(self):
        with closing(self._connect()) as connection:
            rows = connection.execute("SELECT key, value FROM settings_overrides").fetchall()
            return {row["key"]: row["value"] for row in rows}

    def set_setting(self, key, value, actor):
        with closing(self._connect()) as connection:
            connection.execute(
                "INSERT INTO settings_overrides (key, value, updated_at, updated_by) VALUES (?, ?, ?, ?) "
                "ON CONFLICT(key) DO UPDATE SET value = excluded.value, updated_at = excluded.updated_at, updated_by = excluded.updated_by",
                (key, str(value), now_text(), actor or ""),
            )
            connection.commit()

    def clear_setting(self, key):
        with closing(self._connect()) as connection:
            connection.execute("DELETE FROM settings_overrides WHERE key = ?", (str(key),))
            connection.commit()

    def prune_retention(self, days):
        if int(days) <= 0:
            return 0
        cutoff = (datetime.now(timezone.utc) - timedelta(days=int(days))).strftime("%Y-%m-%d %H:%M:%S")
        with closing(self._connect()) as connection:
            connection.execute(
                "DELETE FROM events WHERE ts < ? AND incident_id IN (SELECT id FROM incidents WHERE state != 'open')",
                (cutoff,),
            )
            removed = connection.execute("DELETE FROM incidents WHERE state != 'open' AND updated_at < ?", (cutoff,)).rowcount
            connection.commit()
            return removed

    def add_finding(self, finding):
        with closing(self._connect()) as connection:
            connection.execute(
                "INSERT INTO incident_findings (incident_id, stage, analyst, verdict, score, detail, created_at) VALUES (?, ?, ?, ?, ?, ?, ?)",
                (
                    finding["incident_id"],
                    finding["stage"],
                    finding["analyst"],
                    finding["verdict"],
                    finding["score"],
                    finding["detail"],
                    finding["created_at"],
                ),
            )
            connection.commit()

    def findings(self, incident_id):
        with closing(self._connect()) as connection:
            rows = connection.execute(
                "SELECT * FROM incident_findings WHERE incident_id = ? ORDER BY id", (incident_id,)
            ).fetchall()
            return [dict(row) for row in rows]

    def severity_counts(self, hours=24):
        with closing(self._connect()) as connection:
            rows = connection.execute(
                "SELECT severity, COUNT(*) AS total FROM events WHERE ts >= datetime('now', ?) GROUP BY severity",
                ("-%d hours" % int(hours),),
            ).fetchall()
        return {row["severity"]: row["total"] for row in rows}


def group_key(event):
    if event.kind == "attack":
        return "attack|%s|%s" % (event.rule_id, event.ip)
    if event.rule_id in ("site-down", "site-recovered"):
        return "health|%s" % event.rule_id
    return "error|%s|%s" % (event.rule_id, event.path)

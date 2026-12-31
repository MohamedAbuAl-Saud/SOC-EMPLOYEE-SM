# SOC-EMPLOYEE-SM
# © 2026 Mohamed Abu Al-Saud Izzat. All rights reserved. @A_Y_TR
import argparse

from .notifier import format_alert
from .storage import Store


def main():
    parser = argparse.ArgumentParser(description="Print the exact text the notifier would send to Telegram for one stored event.")
    parser.add_argument("--database", default="data/events.db")
    parser.add_argument("--event-id", type=int, required=True)
    args = parser.parse_args()
    row = Store(args.database).get(args.event_id)
    if not row:
        raise SystemExit("event %d not found" % args.event_id)
    from .events import Event

    event = Event(
        kind=row["kind"],
        rule_id=row["rule_id"],
        rule_name=row["rule_name"],
        category=row["category"],
        severity=row["severity"],
        action=row["action"],
        ip=row["ip"],
        method=row["method"],
        path=row["path"],
        query=row["query"],
        target=row["target"],
        snippet=row["snippet"],
        user_agent=row["user_agent"],
        signature=row["signature"],
        status_code=row["status_code"],
        ts=row["ts"],
        id=row["id"],
        incident_id=row["incident_id"],
    )
    print(format_alert(event, 0, row["analysis"] or None, "" if row["analysis"] else "no GEMINI_API_KEY in .env"))


if __name__ == "__main__":
    main()

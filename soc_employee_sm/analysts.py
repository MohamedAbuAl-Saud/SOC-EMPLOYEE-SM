# SOC-EMPLOYEE-SM
# © 2026 Mohamed Abu Al-Saud Izzat. All rights reserved. @A_Y_TR
import queue
import threading
import time

from . import texts
from .events import error_event

STAGES = ("triage", "investigation", "intel", "reporting")

STAGE_LABELS = {
    "triage": "Triage",
    "investigation": "Investigation",
    "intel": "Source intel",
    "reporting": "Reporting",
}

VERDICTS = texts.VERDICTS


def score_for(incident, events):
    base = {"low": 20, "medium": 40, "high": 65, "critical": 85}.get(incident["severity"], 40)
    base += min(10, incident["count"])
    if incident["kind"] == "error":
        base = min(95, base + 5)
    if any(event["action"] == "blocked" for event in events):
        base += 3
    return max(1, min(100, base))


def verdict_for(incident, score):
    if incident["kind"] == "error":
        return "suspicious"
    if score >= 60:
        return "malicious"
    if score >= 35:
        return "suspicious"
    return "noise"


CLEAR_CLASSES = ("sqli", "command", "traversal")


def escalation(incident, events):
    if incident["kind"] == "error":
        if incident["rule_id"] in ("upstream-timeout", "upstream-unreachable", "site-down") or incident["severity"] == "critical":
            return True, "The site is down or returning critical errors, so this needs attention now."
        if incident["severity"] == "high" or incident["count"] >= 3:
            return True, "The errors are recurring or have a visible effect on visitors."
        return False, "A limited error that was recorded and did not meet the alert bar."
    reasons = []
    if incident["severity"] == "critical":
        reasons.append("its severity is critical")
    if incident["category"] in CLEAR_CLASSES and incident["severity"] in ("high", "critical"):
        reasons.append("it is a clear attack class at high severity")
    if incident["count"] >= 2:
        reasons.append("the source repeated it %d times" % incident["count"])
    if any(event["action"] == "blocked" for event in events):
        reasons.append("a request was actually blocked")
    if reasons:
        return True, "It met the escalation bar because " + ", ".join(reasons) + "."
    if incident["count"] >= 3 and incident["severity"] == "medium":
        return True, "It met the escalation bar through three medium-severity events from the same source."
    return False, "It stayed below the escalation bar: a single %s-severity event, recorded in the log and closed automatically." % incident["severity"]


def triage(context, incident, events):
    score = score_for(incident, events)
    verdict = "suspicious" if incident["kind"] == "error" else verdict_for(incident, score)
    escalate, reason = escalation(incident, events)
    source = incident["country"] or incident["ip"] or "an internal source"
    text = "We recorded \"%s\" from %s. The initial assessment is %d out of 100, currently classified as %s. %s" % (
        incident["title"],
        source,
        score,
        VERDICTS[verdict],
        reason,
    )
    return verdict, score, text


def investigation(context, incident, events):
    deep = texts.deep(incident["category"])
    first = events[0] if events else None
    lines = [
        "Attack class: %s." % deep["class"],
        "Objective: the request appears to %s." % deep["goal"],
        "What success would have given: %s." % deep["gain"],
        "Supporting evidence: %s." % deep["evidence"],
    ]
    if first and first["snippet"]:
        lines.append("The captured request was %s %s, and the matched fragment reads %s." % (first["method"], first["path"], first["snippet"][:180]))
    if len(events) > 1:
        lines.append("The source repeated the attempt %d times, which raises confidence that it is deliberate rather than a stray link." % len(events))
    lines.append("Next step: %s." % deep["next"])
    analysis = next((event["analysis"] for event in events if event["analysis"]), "")
    if analysis:
        lines.append("Model reading: %s" % analysis)
    score = score_for(incident, events)
    verdict = "suspicious" if incident["kind"] == "error" else verdict_for(incident, score)
    return verdict, score, "\n".join(lines)


def intel(context, incident, events):
    ip = incident["ip"]
    country = incident["country"] or ("internal" if ip in ("", "monitor") else "unknown")
    history = context.store.history_summary(ip, limit=5, hours=24) if ip else "none"
    incidents, total = context.store.incidents(state="all", hours=168, limit=100)
    related = [row for row in incidents if row["ip"] == ip and row["id"] != incident["id"]]
    text = "The requests came from %s, geolocated to %s. The same source has %d other incidents in the past week." % (ip or "an unknown address", country, len(related))
    if related:
        text += " The most recent was \"%s\"." % related[0]["title"]
    if history and history != "none":
        text += " Its most recent activity: %s." % history
    return "suspicious" if related else "noise", score_for(incident, events), text


def reporting(context, incident, events):
    described = texts.describe(incident["category"])
    lines = [
        "Incident #%d, \"%s\". It is a %s incident of %s severity with %s."
        % (
            incident["id"],
            incident["title"],
            texts.KIND_LABELS.get(incident["kind"], incident["kind"]).lower(),
            incident["severity"],
            texts.count_phrase(incident["count"], "linked event"),
        ),
        "The source is %s (%s) and the targeted path is %s." % (incident["ip"] or "-", incident["country"] or "unknown", incident["path"] or "-"),
        "Recommended action: %s" % described["action"],
        "Current state: %s." % texts.STATE_LABELS.get(incident["state"], incident["state"]).lower(),
    ]
    return "malicious" if incident["severity"] in ("high", "critical") else "suspicious", score_for(incident, events), " ".join(lines)


RUNNERS = {
    "triage": triage,
    "investigation": investigation,
    "intel": intel,
    "reporting": reporting,
}


def run_pipeline(context, incident_id):
    incident = context.store.incident(incident_id)
    if not incident:
        return []
    events = context.store.incident_events(incident_id, limit=50)
    findings = []
    for stage in STAGES:
        verdict, score, detail = RUNNERS[stage](context, incident, events)
        context.store.add_finding(
            {
                "incident_id": incident_id,
                "stage": stage,
                "analyst": STAGE_LABELS[stage],
                "verdict": verdict,
                "score": score,
                "detail": detail,
                "created_at": time.strftime("%Y-%m-%d %H:%M:%S", time.gmtime()),
            }
        )
        findings.append((stage, verdict, score, detail))
    return findings


class AnalystWorker:
    def __init__(self, context):
        self.context = context
        self._queue = queue.Queue(maxsize=500)
        self._thread = None
        self._stop = threading.Event()

    def submit(self, incident_id):
        if not getattr(self.context.settings, "analyst_enabled", True):
            return
        try:
            self._queue.put_nowait(incident_id)
        except queue.Full:
            pass

    def start(self):
        if self._thread and self._thread.is_alive():
            return
        self._stop.clear()
        self._thread = threading.Thread(target=self._loop, name="analysts", daemon=True)
        self._thread.start()

    def stop(self):
        self._stop.set()
        self._queue.put(None)
        if self._thread:
            self._thread.join(timeout=5)

    def _loop(self):
        while not self._stop.is_set():
            item = self._queue.get()
            if item is None:
                break
            try:
                run_pipeline(self.context, item)
            except Exception:
                pass

# SOC-EMPLOYEE-SM
# © 2026 Mohamed Abu Al-Saud Izzat. All rights reserved. @A_Y_TR
import hmac
import secrets
import time

from flask import Blueprint, Response, abort, current_app, g, jsonify, redirect, render_template, request, session, url_for

from . import report as pdf_report
from . import texts
from .accounts import allowed
from . import attack
from .detector import Match
from .events import attack_event, error_event
from .payload import RequestParts, flatten_headers, sanitize
from .pipeline import record
from .requestinfo import client_ip

blueprint = Blueprint("dashboard", __name__, static_folder="static", static_url_path="/static")

PUBLIC_ENDPOINTS = ("dashboard.login", "dashboard.health", "dashboard.report", "dashboard.static")


def context():
    return current_app.extensions["soc_employee_sm"]


def csrf_token():
    token = session.get("csrf")
    if not token:
        token = secrets.token_urlsafe(24)
        session["csrf"] = token
    return token


def current_user():
    return session.get("username", "")


def current_role():
    return session.get("role", "")


def needs(permission):
    if not allowed(current_role(), permission):
        abort(403)


@blueprint.before_request
def require_login():
    settings = context().settings
    guard = context().console_guard
    ip = client_ip(settings)
    if request.endpoint in ("dashboard.static", "dashboard.health"):
        return None
    if guard.blocked(ip):
        return locked_page("console_blocked.html", 403, guard, ip)
    if guard.locked(ip):
        if request.endpoint == "dashboard.login" and request.method == "POST":
            outcome = guard.suspicion(ip, "sign-in attempt while the console was locked out")
            if outcome["blocked"]:
                block_event(settings, guard, ip, "repeated sign-in attempts while the console was locked out")
                return locked_page("console_blocked.html", 403, guard, ip)
        return locked_page("console_locked.html", 429, guard, ip)
    if not session.get("username") and inspect_console(settings, guard, ip):
        return locked_page("console_blocked.html", 403, guard, ip)
    if request.endpoint in PUBLIC_ENDPOINTS:
        return None
    if not session.get("username"):
        return redirect(url_for("dashboard.login", next=request.path))
    g.current_user = session.get("username")
    g.current_role = session.get("role")
    if request.endpoint == "dashboard.incident_state":
        needs("incident_state")
    return None


def console_parts(settings, ip, body=""):
    path = request.path[len(settings.dashboard_path):] or "/"
    return RequestParts(
        method=request.method,
        path=path,
        query=request.query_string.decode("utf-8", "replace"),
        body=body,
        cookie="",
        user_agent=request.headers.get("User-Agent", ""),
        header=flatten_headers(request.headers.items()),
        content_length=len(body.encode("utf-8")),
        client_ip=ip,
    )


def inspect_console(settings, guard, ip, body=""):
    parts = console_parts(settings, ip, body)
    matches = context().detector.inspect(parts)
    if not matches:
        return False
    for match in matches:
        record(context(), attack_event(match, parts, "logged"))
        if match.severity in ("high", "critical"):
            guard.block(ip, "console request matched rule %s" % match.rule_id)
            security_event("console-guard-block", "Admin console blocked a suspicious source", "high", "blocked", parts, "console request matched %s; %d hours" % (match.rule_name, settings.console_block_hours))
        else:
            guard.suspicion(ip, "console request matched rule %s" % match.rule_id)
    return guard.blocked(ip)


def block_event(settings, guard, ip, reason):
    parts = console_parts(settings, ip)
    security_event("console-guard-block", "Admin console blocked a suspicious source", "high", "blocked", parts, "%s; %d hours" % (reason, settings.console_block_hours))


def security_event(rule_id, name, severity, action, parts, detail):
    match = Match(rule_id, name, "behaviour", severity, "console", detail)
    record(context(), attack_event(match, parts, action))


def locked_page(template, status, guard, ip):
    seconds = guard.block_seconds(ip) or guard.lock_seconds(ip)
    body = render_template(
        template,
        prefix=context().settings.dashboard_path,
        minutes=max(1, int(seconds / 60)),
        moment=time.strftime("%Y-%m-%d %H:%M:%S %Z"),
    )
    return Response(body, status=status, mimetype="text/html")


@blueprint.route("/login", methods=["GET", "POST"])
def login():
    settings = context().settings
    guard = context().console_guard
    ip = client_ip(settings)
    error = None
    if request.method == "POST":
        username = request.form.get("username", "").strip()
        password = request.form.get("password", "")
        if inspect_console(settings, guard, ip, body=username):
            return locked_page("console_blocked.html", 403, guard, ip)
        account = context().accounts.authenticate_password(password)
        if account:
            guard.success(ip)
            session.clear()
            session["username"] = account["username"]
            session["role"] = account["role"]
            session["csrf"] = secrets.token_urlsafe(24)
            context().audit.record(account["username"], "login.success", account["username"], account["role"], ip)
            target = request.args.get("next") or ""
            if not target.startswith("/") or target.startswith("//"):
                target = url_for("dashboard.index")
            return redirect(target)
        context().audit.record(username or "anonymous", "login.failure", username or "password sign-in", "wrong password or inactive account", ip)
        outcome = guard.failure(ip, username)
        if outcome["locked"]:
            parts = console_parts(settings, ip, body=username)
            security_event(
                "console-lockout",
                "Admin console locked out after repeated wrong passwords",
                "high",
                "locked",
                parts,
                "%d wrong passwords from this source; locked for %d minutes" % (outcome["attempts"], settings.console_lock_minutes),
            )
            return locked_page("console_locked.html", 429, guard, ip)
        error = "Wrong password."
    return render_template("login.html", error=error, prefix=settings.dashboard_path)


@blueprint.route("/logout")
def logout():
    if current_user():
        context().audit.record(current_user(), "logout", current_user(), "", client_ip(context().settings))
    session.clear()
    return redirect(url_for("dashboard.login"))


@blueprint.route("/")
def index():
    settings = context().settings
    hours = _as_int(request.args.get("hours"), 24, 1, 8760)
    page = _as_int(request.args.get("page"), 1, 1, 10000)
    filters = {
        "kind": _clean(request.args.get("kind")),
        "rule_id": _clean(request.args.get("rule")),
        "severity": _clean(request.args.get("severity")),
        "action": _clean(request.args.get("action")),
        "ip": _clean(request.args.get("ip")),
        "text": _clean(request.args.get("q")),
    }
    rows, total = context().store.search(
        hours=hours,
        limit=settings.dashboard_page_size,
        offset=(page - 1) * settings.dashboard_page_size,
        **filters,
    )
    incidents, incident_total = context().store.incidents(state="open", hours=hours, limit=20)
    show_all = request.args.get("all") == "1"
    policy = context().policy
    visible = [row for row in incidents if show_all or policy.allows(row["category"], row["severity"])]
    muted = len(incidents) - len(visible)
    return render_template(
        "dashboard.html",
        show_all=show_all,
        muted=muted,
        muted_categories=policy.summary()["muted_categories"],
        muted_severities=policy.summary()["muted_severities"],
        prefix=settings.dashboard_path,
        events=rows,
        total=total,
        page=page,
        pages=max(1, (total + settings.dashboard_page_size - 1) // settings.dashboard_page_size),
        hours=hours,
        filters=filters,
        stats=context().store.stats(hours),
        incidents=[_decorate(row) for row in visible],
        incident_total=incident_total,
        open_counts=context().store.open_incident_counts(hours),
        health=context().health.state(),
        analyst=context().analyst.status(),
        notifier=context().notifier.counters(),
        mode=settings.mode,
        upstream=settings.upstream_url,
        digest_time=settings.digest_time if settings.digest_enabled else "",
        rules=context().store.distinct("rule_id"),
        severities=context().store.distinct("severity"),
        actions=context().store.distinct("action"),
        csrf=csrf_token(),
        labels=texts,
        can_set_state=allowed(current_role(), "incident_state"),
        is_owner=current_role() == "owner",
        user=current_user(),
    )


@blueprint.route("/techniques")
def techniques():
    settings = context().settings
    hours = _as_int(request.args.get("hours"), 168, 1, 8760)
    rows, total = context().store.incidents(state="all", hours=hours, limit=500)
    enriched = []
    for row in rows:
        rule = context().rules.get(row["rule_id"])
        item = dict(row)
        item["technique"] = _technique(context(), row)
        enriched.append(item)
    summary = attack.summary(enriched)
    return render_template(
        "techniques.html",
        prefix=settings.dashboard_path,
        summary=summary,
        hours=hours,
        total=total,
        incidents=[_with_technique(_decorate(row)) for row in rows[:40]],
        labels=texts,
        user=current_user(),
        is_owner=current_role() == "owner",
    )


@blueprint.route("/incidents")
def incidents():
    settings = context().settings
    state = _clean(request.args.get("state")) or "open"
    rows, total = context().store.incidents(state=state, hours=_as_int(request.args.get("hours"), 168, 1, 8760), limit=100)
    show_all = request.args.get("all") == "1"
    policy = context().policy
    visible = [row for row in rows if show_all or policy.allows(row["category"], row["severity"])]
    return render_template(
        "incidents.html",
        show_all=show_all,
        muted=len(rows) - len(visible),
        muted_categories=policy.summary()["muted_categories"],
        muted_severities=policy.summary()["muted_severities"],
        prefix=settings.dashboard_path,
        incidents=[_decorate(row) for row in visible],
        total=total,
        state=state,
        csrf=csrf_token(),
        labels=texts,
        can_set_state=allowed(current_role(), "incident_state"),
        is_owner=current_role() == "owner",
        user=current_user(),
    )


@blueprint.route("/incident/<int:incident_id>")
def incident(incident_id):
    row = context().store.incident(incident_id)
    if not row:
        abort(404)
    events = context().store.incident_events(incident_id)
    analysis = next((event["analysis"] for event in events if event["analysis"]), "")
    related = context().store.events_for_ip(row["ip"], hours=168, limit=200) if row["ip"] else []
    grouped = {}
    for item in related:
        entry = grouped.setdefault(
            item["rule_id"],
            {"rule_id": item["rule_id"], "rule_name": item["rule_name"], "severity": item["severity"], "count": 0, "last": item["ts"], "paths": []},
        )
        entry["count"] += 1
        if item["path"] not in entry["paths"]:
            entry["paths"].append(item["path"])
    source = {
        "ip": row["ip"],
        "country": row.get("country") or "",
        "code": row.get("country_code") or "",
        "events": len(related),
        "first": related[-1]["ts"] if related else "",
        "last": related[0]["ts"] if related else "",
        "agents": sorted({item["user_agent"] for item in related if item["user_agent"]}),
        "block": context().store.active_block(row["ip"]) if row["ip"] else None,
    }
    request_row = next((event for event in events if event["url"] or event["headers"] or event["body"]), events[0] if events else None)
    return render_template(
        "incident.html",
        request_row=request_row,
        source=source,
        related=[dict(entry, paths=entry["paths"][:6]) for entry in grouped.values()],
        related_total=len(related),
        action_label="blocked" if any(event["action"] == "blocked" for event in events) else "logged and forwarded",
        rule=context().rules.get(row["rule_id"]),
        technique=attack.describe(_technique(context(), row)),
        prefix=context().settings.dashboard_path,
        incident=_decorate(row),
        events=events,
        findings=context().store.findings(incident_id),
        analysis=analysis,
        csrf=csrf_token(),
        labels=texts,
        can_set_state=allowed(current_role(), "incident_state"),
        is_owner=current_role() == "owner",
        user=current_user(),
    )


@blueprint.route("/incident/<int:incident_id>/state", methods=["POST"])
def incident_state(incident_id):
    if not hmac.compare_digest(request.form.get("csrf", ""), session.get("csrf", "")):
        abort(400)
    state = request.form.get("state", "open")
    context().store.set_incident_state(incident_id, state)
    context().audit.record(current_user(), "incident.state", "#%d" % incident_id, state, client_ip(context().settings))
    target = request.form.get("next") or url_for("dashboard.incident", incident_id=incident_id)
    if not target.startswith("/") or target.startswith("//"):
        target = url_for("dashboard.incident", incident_id=incident_id)
    return redirect(target)


@blueprint.route("/incident/<int:incident_id>/report.pdf")
def incident_report(incident_id):
    row = context().store.incident(incident_id)
    if not row:
        abort(404)
    if not row["escalated"]:
        return "This incident did not clear the escalation bar, so it has no report. Reason: %s" % row["escalation_reason"], 409
    if not pdf_report.available():
        return "PDF export needs the optional reportlab, arabic-reshaper and python-bidi packages.", 501
    events = context().store.incident_events(incident_id)
    analysis = next((event["analysis"] for event in events if event["analysis"]), "")
    related = context().store.events_for_ip(row["ip"], hours=168, limit=200) if row["ip"] else []
    block = context().store.active_block(row["ip"]) if row["ip"] else None
    summary = {"total": len(related), "rules": len({item["rule_id"] for item in related})}
    payload = pdf_report.build(row, events, context().store.findings(incident_id), analysis, address_block=block, related=summary, technique=attack.describe(_technique(context(), row)))
    context().audit.record(current_user(), "incident.export", "#%d" % incident_id, "pdf", client_ip(context().settings))
    return Response(
        payload,
        mimetype="application/pdf",
        headers={"Content-Disposition": 'attachment; filename="incident-%d.pdf"' % incident_id},
    )


@blueprint.route("/event/<int:event_id>")
def detail(event_id):
    row = context().store.get(event_id)
    if not row:
        abort(404)
    return render_template(
        "event.html",
        request_row=row,
        event=row,
        prefix=context().settings.dashboard_path,
        labels=texts,
        is_owner=current_role() == "owner",
        user=current_user(),
    )


@blueprint.route("/report", methods=["POST"])
def report():
    settings = context().settings
    if not settings.site_key:
        abort(404)
    payload = request.get_json(silent=True) or {}
    if not hmac.compare_digest(str(payload.get("site_key", "")), settings.site_key):
        abort(403)
    ip = client_ip(settings)
    _triggered, count = context().report_limit.hit(ip)
    if count > settings.client_report_max_per_minute:
        return jsonify({"ok": False, "error": "too many reports"}), 429
    status = 0
    try:
        status = int(payload.get("status") or 0)
    except (TypeError, ValueError):
        status = 0
    message = str(payload.get("message", ""))[:300]
    source = str(payload.get("source", ""))[:200]
    stack = str(payload.get("stack", ""))[:600]
    page = str(payload.get("url", ""))[:200]
    if status >= 500:
        rule_id, name, severity = "client-5xx", "Browser reported a server error", "high"
    else:
        rule_id, name, severity = "client-error", "Browser reported a JavaScript error", "medium"
    detail = sanitize(" | ".join(part for part in (message, source, page, stack) if part), settings.snippet_length)
    event = error_event(
        rule_id,
        name,
        severity,
        detail or "no detail sent",
        method="POST",
        path=page or "/report",
        status_code=status,
        ip=ip,
        user_agent=request.headers.get("User-Agent", ""),
        signature="%s|%s" % (rule_id, source or page),
    )
    record(context(), event)
    return jsonify({"ok": True})


@blueprint.route("/health")
def health():
    state = context().health.state()
    return jsonify(
        {
            "status": "down" if state["down"] else "up",
            "upstream": context().settings.upstream_url,
            "detail": state["detail"],
            "last_check": state["last_check"],
            "totals": context().store.stats(1)["totals"],
            "incidents_open": context().store.open_incident_counts(1),
        }
    )


def _with_technique(row):
    info = attack.describe(row.get("technique", ""))
    row["technique_id"] = info["id"] or "-"
    row["technique_name"] = info["name"]
    row["technique_tactic"] = info["tactic"]
    return row


def _technique(context, row):
    rule = context.rules.get(row["rule_id"])
    if rule is not None and rule.technique:
        return rule.technique
    return attack.technique_for(row["rule_id"], row.get("category", ""))


def _decorate(incident):
    row = dict(incident)
    row["text"] = texts.describe(row["category"])
    row["severity_label"] = texts.SEVERITY_LABELS.get(row["severity"], row["severity"])
    row["state_label"] = texts.STATE_LABELS.get(row["state"], row["state"])
    row["kind_label"] = texts.KIND_LABELS.get(row["kind"], row["kind"])
    return row


def _clean(value):
    if value is None:
        return None
    value = value.strip()
    return value or None


def _as_int(value, default, low, high):
    try:
        number = int(value)
    except (TypeError, ValueError):
        return default
    return max(low, min(high, number))

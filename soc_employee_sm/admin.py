# SOC-EMPLOYEE-SM
# © 2026 Mohamed Abu Al-Saud Izzat. All rights reserved. @A_Y_TR
from flask import Blueprint, abort, flash, redirect, render_template, request, session, url_for

from .accounts import PERMISSIONS, ROLES, allowed
from .live_settings import EDITABLE, apply_overrides, coerce
from .requestinfo import client_ip

blueprint = Blueprint("admin", __name__)


def context():
    from flask import current_app

    return current_app.extensions["soc_employee_sm"]


def current_role():
    return session.get("role", "")


def require_owner():
    if not session.get("username") or current_role() != "owner":
        abort(403)


@blueprint.before_request
def guard():
    if not session.get("username"):
        return redirect(url_for("dashboard.login", next=request.path))
    if current_role() != "owner":
        abort(403)
    return None


@blueprint.route("/")
def index():
    return redirect(url_for("admin.status"))


@blueprint.route("/accounts", methods=["GET", "POST"])
def accounts():
    store = context().store
    error = None
    if request.method == "POST":
        action = request.form.get("action", "create")
        username = request.form.get("username", "").strip()
        try:
            if action == "create":
                created = context().accounts.create(
                    username,
                    request.form.get("password", ""),
                    request.form.get("role", "analyst"),
                    session.get("username"),
                )
                context().audit.record(session.get("username"), "account.create", created["username"], created["role"], client_ip(context().settings))
                flash("Account %s created as %s." % (created["username"], created["role"]))
            elif action == "password":
                context().accounts.change_password(username, request.form.get("password", ""))
                context().audit.record(session.get("username"), "account.password", username, "password changed", client_ip(context().settings))
                flash("Password changed for %s." % username)
            elif action == "toggle":
                active = request.form.get("active") == "1"
                if username == session.get("username"):
                    raise ValueError("you cannot disable your own account")
                context().accounts.set_active(username, active)
                context().audit.record(session.get("username"), "account.toggle", username, "active=%s" % active, client_ip(context().settings))
                flash("Account %s %s." % (username, "enabled" if active else "disabled"))
            else:
                raise ValueError("unknown action")
        except ValueError as problem:
            error = str(problem)
    return render_template(
        "admin_accounts.html",
        accounts=store.accounts(),
        error=error,
        roles=ROLES,
        username=session.get("username"),
    )


@blueprint.route("/rules", methods=["GET", "POST"])
def rules():
    store = context().store
    if request.method == "POST":
        rule_id = request.form.get("rule_id", "")
        enabled = request.form.get("enabled") == "1"
        rule = context().rules.get(rule_id)
        if not rule:
            abort(404)
        store.set_rule_enabled(rule_id, enabled, session.get("username"))
        context().detector.set_disabled(store.disabled_rules())
        context().audit.record(session.get("username"), "rule.toggle", rule_id, "enabled=%s" % enabled, client_ip(context().settings))
        flash("Rule %s %s." % (rule_id, "enabled" if enabled else "disabled"))
        return redirect(url_for("admin.rules"))
    disabled = store.disabled_rules()
    counts = {row["rule_id"]: row["total"] for row in store.stats(720)["per_rule"]}
    ordered = sorted(context().rules.values(), key=lambda rule: (rule.category, rule.id))
    return render_template(
        "admin_rules.html",
        rules=ordered,
        disabled=disabled,
        hits=counts,
    )


@blueprint.route("/settings", methods=["GET", "POST"])
def settings():
    error = None
    if request.method == "POST":
        try:
            for name in EDITABLE:
                if name not in request.form:
                    continue
                value = request.form.get(name)
                if name in ("digest_enabled", "ai_enabled"):
                    value = "true" if value == "1" else "false"
                coerce(name, value)
                context().store.set_setting(name, value, session.get("username"))
            apply_overrides(context())
            context().audit.record(session.get("username"), "settings.update", "settings", ",".join(sorted(EDITABLE)), client_ip(context().settings))
            flash("Settings applied.")
        except (ValueError, TypeError) as problem:
            error = str(problem)
    live = context().settings
    return render_template(
        "admin_settings.html",
        values={name: getattr(live, name) for name in EDITABLE},
        overrides=context().store.settings_overrides(),
        error=error,
    )


@blueprint.route("/blocks", methods=["GET", "POST"])
def blocks():
    if request.method == "POST":
        action = request.form.get("action", "block")
        ip = request.form.get("ip", "").strip()
        try:
            if action == "block":
                context().blocklist.block(ip, request.form.get("reason", "manual block"), actor=session.get("username"))
                flash("%s blocked." % ip)
            elif action == "unblock":
                context().blocklist.unblock(ip, actor=session.get("username"))
                context().console_guard.clear(ip)
                flash("%s unblocked." % ip)
            else:
                raise ValueError("unknown action")
        except ValueError as problem:
            flash(str(problem))
        return redirect(url_for("admin.blocks"))
    return render_template(
        "admin_blocks.html",
        blocks=context().blocklist.active(),
        enabled=context().settings.ip_blocking_enabled,
        threshold=context().settings.ip_block_threshold,
        minutes=context().settings.ip_block_minutes,
    )


@blueprint.route("/audit")
def audit():
    actor = request.args.get("actor") or None
    action = request.args.get("action") or None
    entries = context().audit.entries(limit=300, actor=actor, action=action)
    actors = sorted({row["actor"] for row in entries})
    actions = sorted({row["action"] for row in entries})
    return render_template("admin_audit.html", entries=entries, actors=actors, actions=actions, actor=actor, action=action)


@blueprint.route("/alerts", methods=["GET", "POST"])
def alerts():
    if request.method == "POST":
        categories = request.form.getlist("category")
        severities = request.form.getlist("severity")
        context().policy.update(categories, severities, session.get("username"))
        context().audit.record(
            session.get("username"),
            "alerts.policy",
            "alert policy",
            "categories=%s; severities=%s" % (",".join(categories), ",".join(severities)),
            client_ip(context().settings),
        )
        flash("Saved. The switches apply to the console inbox and to Telegram together.")
        return redirect(url_for("admin.alerts"))
    return render_template("admin_alerts.html", policy=context().policy.summary(), notifier=context().notifier.counters())


@blueprint.route("/delete", methods=["POST"])
def delete():
    what = request.form.get("what", "")
    raw = request.form.get("id", "")
    confirm = request.form.get("confirm", "").strip().upper()
    target = request.form.get("next") or url_for("dashboard.index")
    if not target.startswith("/") or target.startswith("//"):
        target = url_for("dashboard.index")
    try:
        ident = int(raw)
    except (TypeError, ValueError):
        flash("That record does not exist.")
        return redirect(target)
    if confirm != "DELETE":
        flash("Nothing was deleted. Type DELETE in the box to confirm.")
        return redirect(target)
    ip = client_ip(context().settings)
    if what == "event":
        removed = context().store.delete_event(ident)
        context().audit.record(session.get("username"), "event.delete", "#%d" % ident, "deleted from the console by the owner", ip)
    elif what == "incident":
        removed = context().store.delete_incident(ident)
        context().audit.record(session.get("username"), "incident.delete", "#%d" % ident, "deleted with its events from the console by the owner", ip)
        target = url_for("dashboard.incidents")
    else:
        flash("Unknown record type.")
        return redirect(target)
    flash("Removed %d record(s). The deletion is in the audit log." % removed)
    return redirect(target)


@blueprint.route("/status")
def status():
    live = context().settings
    stats = context().store.stats(24)
    severity = context().store.severity_counts(24)
    return render_template(
        "admin_status.html",
        settings=live,
        stats=stats,
        severity=severity,
        health=context().health.state(),
        notifier=context().notifier.counters(),
        analyst=context().analyst.status(),
        uptime=context().uptime(),
        requests_seen=context().requests_seen,
        open_counts=context().store.open_incident_counts(24),
        logwatch=context().logwatch.state(),
        console=context().console_guard.state(),
        console_policy={
            "attempts": live.console_lock_attempts,
            "lock_minutes": live.console_lock_minutes,
            "block_hours": live.console_block_hours,
        },
        permissions=sorted(PERMISSIONS.get(current_role(), set())),
        role=current_role(),
        allowed=allowed,
    )

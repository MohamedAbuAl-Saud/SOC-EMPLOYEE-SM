# SOC-EMPLOYEE-SM
# © 2026 Mohamed Abu Al-Saud Izzat. All rights reserved. @A_Y_TR
import time
from dataclasses import dataclass, field, replace
from datetime import datetime, timezone

from flask import Flask, Response, abort, g, render_template, request, session

from . import rules as rule_loader
from .accounts import Accounts
from .alertpolicy import AlertPolicy
from .admin import blueprint as admin_blueprint
from .analysis import Analyst
from .analysts import AnalystWorker
from .audit import AuditLog
from .blocklist import BlockList
from .config import load_settings
from .console_guard import ConsoleGuard
from .dashboard import blueprint as dashboard_blueprint
from .detector import Detector, Match
from .digest import Digest
from .events import attack_event, error_event
from .geoip import Resolver
from .health import HealthMonitor
from .live_settings import LiveSettings, apply_overrides
from .logwatch import LogWatcher
from .notifier import Notifier, build_transport
from .packets import PacketWatcher
from .pipeline import record
from .proxy import Proxy, UpstreamFailure
from .requestinfo import build_parts, client_ip, is_dashboard
from .state import BehaviourGuard, SlidingWindow
from .storage import Store
from .throttle import AlertThrottle
from .version import VERSION

PROXY_METHODS = ["GET", "POST", "PUT", "PATCH", "DELETE", "HEAD", "OPTIONS"]


@dataclass
class Context:
    settings: object
    detector: object
    store: object
    notifier: object
    guard: object
    throttle: object
    proxy: object
    health: object
    analyst: object
    resolver: object
    digest: object
    report_limit: object
    accounts: object
    audit: object
    analysts: object
    blocklist: object
    rules: dict
    prefix: str
    logwatch: object = None
    packets: object = None
    console_guard: object = None
    policy: object = None
    started_at: float = 0.0
    requests_seen: int = 0
    env_path: str = ""
    startup: dict = field(default_factory=dict)
    transport_signature: tuple = ()
    analyst_signature: tuple = ()

    def uptime(self):
        if not self.started_at:
            return 0
        return int(time.time() - self.started_at)


def create_app(settings=None, rules=None, store=None, transport=None, clock=time.time, env_path=""):
    settings = LiveSettings(settings or load_settings())
    rule_list = rules if rules is not None else rule_loader.load_rules(settings.rules_dir)
    store = store or Store(settings.database_path)
    throttle = AlertThrottle(settings.rule_cooldown_seconds, clock, max_per_hour=settings.alert_max_per_hour)
    if transport is None:
        transport = build_transport(settings)
    policy = AlertPolicy(store, settings)
    policy.refresh()
    analyst = Analyst(settings)
    notifier = Notifier(
        transport,
        throttle,
        settings.telegram_enabled,
        settings.alert_min_severity,
        analyst=analyst,
        store=store,
        on_sent=lambda event: store.mark_notified(event.id) if event.id else None,
        history_limit=settings.ai_max_history_events,
        policy=policy,
    )
    resolver = Resolver(settings, store)
    context = Context(
        settings=settings,
        detector=Detector(rule_list, settings),
        store=store,
        notifier=notifier,
        guard=BehaviourGuard(settings, clock),
        throttle=throttle,
        proxy=Proxy(settings),
        health=HealthMonitor(settings, store, notifier),
        analyst=analyst,
        resolver=resolver,
        digest=Digest(settings, store, transport),
        report_limit=SlidingWindow(settings.client_report_max_per_minute, 60),
        accounts=Accounts(store),
        blocklist=BlockList(store, settings),
        audit=AuditLog(store),
        analysts=None,
        rules=rule_loader.rule_index(rule_list),
        prefix=settings.dashboard_path,
        started_at=time.time(),
        env_path=env_path,
        startup=settings.as_dict(),
        transport_signature=(settings.telegram_api_base, settings.telegram_bot_token, settings.telegram_chat_id, bool(settings.telegram_enabled)),
        analyst_signature=(bool(settings.ai_enabled), settings.gemini_api_key, settings.gemini_model),
    )
    context.policy = policy
    context.console_guard = ConsoleGuard(settings, context.blocklist, context.audit, clock)
    context.analysts = AnalystWorker(context)
    context.logwatch = LogWatcher(settings, store, context.detector)
    context.logwatch.attach(context)
    context.packets = PacketWatcher(settings, context, clock)
    context.detector.set_disabled(store.disabled_rules())
    context.accounts.bootstrap(settings.dashboard_username, settings.dashboard_password)
    apply_overrides(context)

    app = Flask(__name__, static_folder=None)
    app.secret_key = settings.secret_key
    app.config["MAX_CONTENT_LENGTH"] = settings.max_body_bytes
    app.config["SESSION_COOKIE_HTTPONLY"] = True
    app.config["SESSION_COOKIE_SAMESITE"] = "Lax"
    app.config["soc_employee_sm"] = context
    app.extensions["soc_employee_sm"] = context

    app.register_blueprint(dashboard_blueprint, url_prefix=settings.dashboard_path)
    app.register_blueprint(admin_blueprint, url_prefix=settings.dashboard_path + "/admin")

    @app.context_processor
    def inject_globals():
        return {"version": VERSION, "prefix": settings.dashboard_path, "csrf": session.get("csrf", "")}

    @app.template_filter("local")
    def local_time(value):
        if not value:
            return ""
        try:
            moment = datetime.strptime(value, "%Y-%m-%d %H:%M:%S").replace(tzinfo=timezone.utc)
        except (ValueError, TypeError):
            return value
        return moment.astimezone().strftime("%Y-%m-%d %H:%M:%S")

    @app.before_request
    def guard_request_shape():
        header_count = len(request.headers)
        header_bytes = sum(len(key) + len(value) + 4 for key, value in request.headers.items())
        longest = max([len(value) for value in request.headers.values()] or [0])
        if header_count > settings.max_header_count or header_bytes > settings.max_header_bytes or longest > settings.max_line_length:
            return Response(
                render_template("error_page.html", title="Request rejected", status=431, detail="This request carries more header data than the monitor accepts."),
                status=431,
                mimetype="text/html",
            )
        if request.headers.get("Content-Length") and request.headers.get("Transfer-Encoding"):
            return Response(
                render_template("error_page.html", title="Request rejected", status=400, detail="This request sets both a length and a transfer encoding, which is how request smuggling is built."),
                status=400,
                mimetype="text/html",
            )
        return None

    @app.before_request
    def inspect_request():
        g.soc_employee_sm_events = []
        g.soc_employee_sm_parts = None
        g.soc_employee_sm_ip = client_ip(settings)
        context.requests_seen += 1
        if is_dashboard(settings, request.path):
            return None
        if settings.is_exempt(g.soc_employee_sm_ip):
            return None
        if context.console_guard.blocked(g.soc_employee_sm_ip) or context.blocklist.is_blocked(g.soc_employee_sm_ip):
            return Response(render_template("blocked.html", rule="this address is blocked after repeated confirmed incidents", moment=time.strftime("%Y-%m-%d %H:%M:%S %Z"), prefix=settings.dashboard_path), status=settings.block_status, mimetype="text/html")
        parts = build_parts(settings, g.soc_employee_sm_ip)
        g.soc_employee_sm_parts = parts
        matches = context.detector.inspect(parts) + context.guard.observe_request(parts)
        if not matches:
            return None
        blocked = False
        for match in matches:
            is_block = settings.mode == "block" and settings.severity_at_least(match.severity, settings.block_min_severity)
            event = attack_event(match, parts, "blocked" if is_block else "logged")
            stored = record(context, event)
            g.soc_employee_sm_events.append(stored.id)
            blocked = blocked or is_block
        if blocked:
            body = render_template("blocked.html", rule=matches[0].rule_name, moment=time.strftime("%Y-%m-%d %H:%M:%S %Z"), prefix=settings.dashboard_path)
            return Response(body, status=settings.block_status, mimetype="text/html")
        return None

    @app.after_request
    def finalize_response(response):
        parts = getattr(g, "soc_employee_sm_parts", None)
        if parts is None:
            return response
        event_ids = getattr(g, "soc_employee_sm_events", [])
        if event_ids:
            context.store.set_status(event_ids, response.status_code)
        for match in context.guard.observe_response(parts, response.status_code):
            record(context, attack_event(match, parts, "logged", status_code=response.status_code))
        return response

    @app.errorhandler(413)
    def request_too_large(_error):
        parts = getattr(g, "soc_employee_sm_parts", None)
        if parts is not None:
            rule = context.rules.get("malformed-oversized-body")
            match = Match(
                rule.id if rule else "malformed-oversized-body",
                rule.name if rule else "Request body too large",
                rule.category if rule else "malformed",
                rule.severity if rule else "medium",
                "body",
                "body exceeded %d bytes" % settings.max_body_bytes,
            )
            record(context, attack_event(match, parts, "logged", status_code=413))
        body = render_template("error_page.html", title="Request too large", status=413, detail="This request body is larger than the monitor allows.")
        return Response(body, status=413, mimetype="text/html")

    @app.route("/", defaults={"path": ""}, methods=PROXY_METHODS)
    @app.route("/<path:path>", methods=PROXY_METHODS)
    def forward(path):
        if is_dashboard(settings, request.path):
            abort(404)
        parts = getattr(g, "soc_employee_sm_parts", None)
        if parts is None:
            parts = build_parts(settings, g.soc_employee_sm_ip)
            g.soc_employee_sm_parts = parts
        body = request.get_data(cache=True)
        try:
            upstream = context.proxy.forward(parts, request.headers, body)
        except UpstreamFailure as failure:
            return upstream_failure(context, parts, failure)
        if upstream.status_code >= 500:
            record_upstream_error(context, parts, upstream.status_code)
        return context.proxy.build_response(upstream)

    return app


def reload_rules(context):
    return rule_loader.reload(context)


def record_upstream_error(context, parts, status_code):
    event = error_event(
        "upstream-5xx",
        "Upstream returned a server error",
        "high",
        "%s %s answered with status %d" % (parts.method, parts.path, status_code),
        method=parts.method,
        path=parts.path,
        status_code=status_code,
        ip=parts.client_ip,
        user_agent=parts.user_agent,
        signature="upstream-5xx|%d|%s" % (status_code, parts.path),
    )
    record(context, event)


def upstream_failure(context, parts, failure):
    rule_id = "upstream-timeout" if failure.kind == "timeout" else "upstream-unreachable"
    name = "Upstream timed out" if failure.kind == "timeout" else "Upstream is unreachable"
    event = error_event(
        rule_id,
        name,
        "critical",
        failure.detail,
        method=parts.method,
        path=parts.path,
        status_code=failure.status,
        ip=parts.client_ip,
        user_agent=parts.user_agent,
        signature="%s|%s" % (rule_id, failure.detail),
    )
    record(context, event)
    body = render_template("error_page.html", title=name, status=failure.status, detail=failure.detail)
    return Response(body, status=failure.status, mimetype="text/html")

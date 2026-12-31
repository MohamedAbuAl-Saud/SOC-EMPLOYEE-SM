# SOC-EMPLOYEE-SM
# © 2026 Mohamed Abu Al-Saud Izzat. All rights reserved. @A_Y_TR
from dataclasses import replace, fields

from . import settings_registry
from .analysis import Analyst
from .notifier import build_transport

EDITABLE = settings_registry.editable()
IN_ENV = settings_registry.ENV_NAMES


def coerce(name, value):
    kind = EDITABLE[name]
    if kind == "bool":
        return str(value).strip().lower() in ("1", "true", "yes", "on")
    if kind == "int":
        return int(str(value).strip())
    if kind == "float":
        return float(str(value).strip())
    return str(value).strip()


class LiveSettings:
    def __init__(self, settings):
        object.__setattr__(self, "_current", settings)

    def __getattr__(self, name):
        return getattr(object.__getattribute__(self, "_current"), name)

    def update(self, **changes):
        from .config import validate_settings

        unknown = [name for name in changes if name not in {field.name for field in fields(type(self._current))}]
        if unknown:
            raise ValueError("unknown setting %s" % ", ".join(unknown))
        candidate = replace(self._current, **changes)
        validate_settings(candidate)
        object.__setattr__(self, "_current", candidate)
        return candidate

    def as_dict(self):
        return {field.name: getattr(self._current, field.name) for field in fields(type(self._current))}


def apply_overrides(context):
    stored = context.store.settings_overrides()
    changes = {}
    for name, value in stored.items():
        if name not in EDITABLE or name in IN_ENV:
            continue
        try:
            changes[name] = coerce(name, value)
        except (ValueError, TypeError):
            continue
    if changes:
        context.settings.update(**changes)
    settings = context.settings
    context.guard.refresh()
    context.throttle.cooldown_seconds = settings.rule_cooldown_seconds
    context.throttle.max_per_hour = settings.alert_max_per_hour
    context.notifier.min_severity = settings.alert_min_severity
    context.notifier.enabled = settings.telegram_enabled
    retarget(context, settings)
    refresh_analyst(context, settings)
    for name in ("health", "logwatch", "packets"):
        component = getattr(context, name, None)
        if component is not None and hasattr(component, "refresh"):
            component.refresh(settings)
    if getattr(context, "policy", None) is not None:
        context.policy.refresh()
    return changes


def retarget(context, settings):
    signature = (settings.telegram_api_base, settings.telegram_bot_token, settings.telegram_chat_id, bool(settings.telegram_enabled))
    if context.transport_signature == signature:
        return
    context.notifier.transport = build_transport(settings)
    context.transport_signature = signature


def refresh_analyst(context, settings):
    signature = (bool(settings.ai_enabled), settings.gemini_api_key, settings.gemini_model)
    if context.analyst_signature == signature:
        return
    fresh = Analyst(settings)
    context.analyst = fresh
    context.notifier.analyst = fresh
    context.analyst_signature = signature

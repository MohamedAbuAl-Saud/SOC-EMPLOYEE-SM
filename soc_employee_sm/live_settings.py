# SOC-EMPLOYEE-SM
# © 2026 Mohamed Abu Al-Saud Izzat. All rights reserved. @A_Y_TR
from dataclasses import replace, fields

from . import settings_registry

EDITABLE = settings_registry.editable()


def coerce(name, value):
    kind = EDITABLE[name]
    if kind == "bool":
        return str(value).strip().lower() in ("1", "true", "yes", "on")
    if kind == "int":
        return int(str(value).strip())
    if kind == "float":
        return float(str(value).strip())
    if kind == "secret":
        return str(value).strip()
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
    overrides = context.store.settings_overrides()
    changes = {}
    for name, value in overrides.items():
        if name in EDITABLE:
            changes[name] = coerce(name, value)
    if changes:
        context.settings.update(**changes)
    settings = context.settings
    context.guard.refresh()
    context.throttle.cooldown_seconds = settings.rule_cooldown_seconds
    context.notifier.min_severity = settings.alert_min_severity
    context.notifier.enabled = settings.telegram_enabled
    for name in ("health", "logwatch", "packets"):
        component = getattr(context, name, None)
        if component is not None and hasattr(component, "refresh"):
            component.refresh(settings)
    if getattr(context, "policy", None) is not None:
        context.policy.refresh()
    if context.analyst.available() != bool(settings.ai_enabled and settings.gemini_api_key):
        from .analysis import Analyst

        fresh = Analyst(settings)
        context.analyst = fresh
        context.notifier.analyst = fresh
    return changes

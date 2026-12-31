# SOC-EMPLOYEE-SM
# © 2026 Mohamed Abu Al-Saud Izzat. All rights reserved. @A_Y_TR
from .config import SEVERITY_ORDER

CATEGORY_LABELS = {
    "sqli": "SQL injection attempts",
    "xss": "Cross-site scripting attempts",
    "traversal": "Path traversal and file access",
    "command": "Command injection attempts",
    "scanner": "External scanning tools",
    "probe": "Path probing and hidden files",
    "malformed": "Malformed or oversized requests",
    "behaviour": "Behavioural: brute force, flooding, console abuse",
    "availability": "Site and browser errors",
    "upstream": "Upstream and downtime",
}

SEVERITY_LABELS = {"low": "Low", "medium": "Medium", "high": "High", "critical": "Critical"}

CATEGORY_KEY = "alert_categories"
SEVERITY_KEY = "alert_severities"


def _split(value):
    return tuple(part.strip() for part in str(value or "").split(",") if part.strip())


class AlertPolicy:
    def __init__(self, store, settings):
        self.store = store
        self.settings = settings
        self._categories = None
        self._severities = None

    def defaults(self):
        categories = _split(getattr(self.settings, "alert_categories", "")) or tuple(CATEGORY_LABELS)
        severities = _split(getattr(self.settings, "alert_severities", "")) or ("medium", "high", "critical")
        return categories, severities

    def refresh(self):
        stored = self.store.settings_overrides()
        default_categories, default_severities = self.defaults()
        categories = _split(stored.get(CATEGORY_KEY)) or default_categories
        severities = _split(stored.get(SEVERITY_KEY)) or default_severities
        self._categories = {name: name in categories for name in CATEGORY_LABELS}
        self._severities = {name: name in severities for name in SEVERITY_ORDER}
        return self

    def categories(self):
        if self._categories is None:
            self.refresh()
        return dict(self._categories)

    def severities(self):
        if self._severities is None:
            self.refresh()
        return dict(self._severities)

    def allows(self, category, severity):
        return self.categories().get(category, True) and self.severities().get(severity, True)

    def allows_event(self, event):
        return self.allows(getattr(event, "category", ""), getattr(event, "severity", ""))

    def update(self, categories, severities, actor):
        chosen_categories = [name for name in CATEGORY_LABELS if name in set(categories)]
        chosen_severities = [name for name in SEVERITY_ORDER if name in set(severities)]
        self.store.set_setting(CATEGORY_KEY, ",".join(chosen_categories), actor)
        self.store.set_setting(SEVERITY_KEY, ",".join(chosen_severities), actor)
        self.refresh()
        return self.summary()

    def summary(self):
        categories = self.categories()
        severities = self.severities()
        return {
            "categories": categories,
            "severities": severities,
            "muted_categories": [name for name, on in categories.items() if not on],
            "muted_severities": [name for name, on in severities.items() if not on],
            "label": CATEGORY_LABELS,
            "severity_label": SEVERITY_LABELS,
        }

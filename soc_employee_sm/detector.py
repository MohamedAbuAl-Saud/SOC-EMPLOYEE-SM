# SOC-EMPLOYEE-SM
# © 2026 Mohamed Abu Al-Saud Izzat. All rights reserved. @A_Y_TR
from dataclasses import dataclass

from . import checks, safe_regex
from .payload import sanitize, variants


@dataclass(frozen=True)
class Match:
    rule_id: str
    rule_name: str
    category: str
    severity: str
    target: str
    snippet: str


class Detector:
    def __init__(self, rules, settings, disabled=None):
        self.rules = rules
        self.settings = settings
        self.disabled = set(disabled or ())

    def set_disabled(self, rule_ids):
        self.disabled = set(rule_ids)

    def set_rules(self, rules):
        self.rules = rules

    def active_rules(self):
        return [rule for rule in self.rules if rule.id not in self.disabled]

    def inspect(self, parts):
        found = []
        for rule in self.active_rules():
            match = self._match(rule, parts)
            if match:
                found.append(match)
        return found

    def _match(self, rule, parts):
        if rule.structural:
            detail = checks.run(rule.structural, parts, self.settings)
            if detail:
                return Match(rule.id, rule.name, rule.category, rule.severity, rule.structural, sanitize(detail, self.settings.snippet_length))
            return None
        for target in rule.targets:
            for value in parts.values(target):
                if not value:
                    continue
                value = safe_regex.bounded(value)
                candidates = variants(value) if rule.decode else (value,)
                for candidate in candidates:
                    if rule.pattern.search(candidate):
                        return Match(rule.id, rule.name, rule.category, rule.severity, target, sanitize(candidate, self.settings.snippet_length))
        return None

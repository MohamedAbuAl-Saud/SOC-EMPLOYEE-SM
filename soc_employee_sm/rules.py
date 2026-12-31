# SOC-EMPLOYEE-SM
# © 2026 Mohamed Abu Al-Saud Izzat. All rights reserved. @A_Y_TR
import json
import re
from dataclasses import dataclass
from pathlib import Path

from . import attack, safe_regex

SEVERITIES = ("low", "medium", "high", "critical")
STRUCTURAL_CHECKS = (
    "null_byte",
    "control_characters",
    "invalid_percent_encoding",
    "too_many_parameters",
    "overlong_query",
    "header_injection",
    "oversized_body",
    "double_encoded_payload",
)


@dataclass(frozen=True)
class Rule:
    id: str
    name: str
    category: str
    severity: str
    targets: tuple
    pattern: object
    structural: str
    decode: bool
    description: str
    technique: str = ""


def _compile(raw, rule_id):
    risk = safe_regex.risky(raw)
    if risk:
        raise ValueError("rule %s uses %s" % (rule_id, risk))
    try:
        return re.compile(raw)
    except re.error as error:
        raise ValueError("rule %s has an invalid pattern: %s" % (rule_id, error))


def _build_rule(document, entry):
    rule_id = entry["id"]
    severity = entry.get("severity", "medium")
    if severity not in SEVERITIES:
        raise ValueError("rule %s has an unknown severity %s" % (rule_id, severity))
    structural = entry.get("structural")
    if structural and structural not in STRUCTURAL_CHECKS:
        raise ValueError("rule %s uses an unknown structural check %s" % (rule_id, structural))
    pattern = None if structural else _compile(entry["pattern"], rule_id)
    category = document.get("category", "general")
    technique = entry.get("technique") or attack.technique_for(rule_id, category)
    if technique and not attack.valid(technique):
        raise ValueError("rule %s uses an unknown ATT&CK technique %s" % (rule_id, technique))
    targets = tuple(entry.get("targets", document.get("targets", ["path", "query", "body", "cookie"])))
    return Rule(
        id=rule_id,
        name=entry.get("name", rule_id),
        category=category,
        severity=severity,
        targets=targets,
        pattern=pattern,
        structural=structural,
        decode=bool(entry.get("decode", document.get("decode", True))),
        description=entry.get("description", document.get("description", "")),
        technique=technique,
    )


def load_rules(directory):
    rules = []
    seen = set()
    folder = Path(directory)
    if not folder.is_dir():
        raise FileNotFoundError("rules directory not found: %s" % directory)
    for path in sorted(folder.glob("*.json")):
        document = json.loads(path.read_text(encoding="utf-8"))
        for entry in document.get("rules", []):
            rule = _build_rule(document, entry)
            if rule.id in seen:
                raise ValueError("duplicate rule id %s in %s" % (rule.id, path.name))
            seen.add(rule.id)
            rules.append(rule)
    if not rules:
        raise ValueError("no rules loaded from %s" % directory)
    return rules


def build_one(document):
    return _build_rule(document, document["rules"][0])


def reload(context):
    loaded = load_rules(context.settings.rules_dir)
    context.detector.set_rules(loaded)
    context.rules = rule_index(loaded)
    context.detector.set_disabled(context.store.disabled_rules())
    return context.rules


def rule_index(rules):
    return {rule.id: rule for rule in rules}

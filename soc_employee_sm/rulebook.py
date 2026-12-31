# SOC-EMPLOYEE-SM
# © 2026 Mohamed Abu Al-Saud Izzat. All rights reserved. @A_Y_TR
import json
import re
from pathlib import Path

from . import attack, safe_regex, texts
from .rules import SEVERITIES, STRUCTURAL_CHECKS, load_rules

RULE_ID = re.compile(r"^[a-z][a-z0-9-]{2,49}$")
TARGETS = ("path", "query", "body", "cookie", "user_agent", "header")
CUSTOM_PREFIX = "custom-"


def categories():
    return sorted(texts.CATEGORIES)


def custom_path(rules_dir, rule_id):
    return Path(rules_dir) / ("%s%s.json" % (CUSTOM_PREFIX, rule_id))


def is_custom(rules_dir, rule_id):
    return custom_path(rules_dir, rule_id).exists()


def custom_ids(rules_dir):
    folder = Path(rules_dir)
    return sorted(path.stem[len(CUSTOM_PREFIX):] for path in folder.glob(CUSTOM_PREFIX + "*.json"))


def clean(form):
    targets = [value for value in form.getlist("targets") if value in TARGETS] if hasattr(form, "getlist") else list(form.get("targets", []))
    return {
        "id": str(form.get("id", "")).strip().lower(),
        "name": str(form.get("name", "")).strip(),
        "category": str(form.get("category", "")).strip(),
        "severity": str(form.get("severity", "")).strip(),
        "technique": str(form.get("technique", "")).strip().upper(),
        "targets": targets,
        "pattern": str(form.get("pattern", "")),
        "structural": str(form.get("structural", "")).strip(),
        "decode": str(form.get("decode", "")) in ("1", "on", "true", "yes"),
        "description": str(form.get("description", "")).strip(),
    }


def validate(values, rules_dir, previous_id=None):
    errors = []
    if not RULE_ID.match(values["id"]):
        errors.append("The id must be lowercase letters, digits and dashes, 3 to 50 characters, starting with a letter.")
    elif values["id"] != previous_id and (custom_path(rules_dir, values["id"]).exists() or _shipped(rules_dir, values["id"])):
        errors.append("A rule with the id %s already exists." % values["id"])
    if len(values["name"]) < 3:
        errors.append("Give the rule a name of at least 3 characters.")
    if values["category"] not in texts.CATEGORIES:
        errors.append("Choose one of the known categories.")
    if values["severity"] not in SEVERITIES:
        errors.append("Choose a severity: low, medium, high or critical.")
    if values["technique"] and not attack.valid(values["technique"]):
        errors.append("That ATT&CK technique is not in the map. Leave it empty or use one like T1190.")
    if values["structural"] and values["structural"] not in STRUCTURAL_CHECKS:
        errors.append("That structural check does not exist.")
    if not values["targets"]:
        errors.append("Choose at least one place to match: path, query, body, cookie, user agent or headers.")
    if not values["structural"]:
        if not values["pattern"]:
            errors.append("Write a pattern, or pick a structural check instead.")
        else:
            try:
                re.compile(values["pattern"])
            except re.error as problem:
                errors.append("The pattern is not a valid regular expression: %s" % problem)
            risk = safe_regex.risky(values["pattern"])
            if risk:
                errors.append("This pattern uses %s. Rewrite it without nested quantifiers, because a crafted request could stall the monitor." % risk)
    return errors


def _shipped(rules_dir, rule_id):
    try:
        loaded = load_rules(rules_dir)
    except (ValueError, FileNotFoundError):
        return False
    for rule in loaded:
        if rule.id == rule_id:
            return True
    return False


def document(values):
    entry = {
        "id": values["id"],
        "name": values["name"],
        "severity": values["severity"],
        "description": values["description"] or values["name"],
    }
    if values["technique"]:
        entry["technique"] = values["technique"]
    if values["structural"]:
        entry["structural"] = values["structural"]
    else:
        entry["pattern"] = values["pattern"]
    return {
        "category": values["category"],
        "title": values["name"],
        "description": values["description"] or values["name"],
        "targets": values["targets"],
        "decode": values["decode"],
        "rules": [entry],
    }


def save(rules_dir, values, previous_id=None):
    target = custom_path(rules_dir, values["id"])
    if previous_id and previous_id != values["id"]:
        old = custom_path(rules_dir, previous_id)
        if old.exists():
            old.unlink()
    target.write_text(json.dumps(document(values), indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    return target


def remove(rules_dir, rule_id):
    target = custom_path(rules_dir, rule_id)
    if not target.exists():
        raise ValueError("%s is a shipped rule, it cannot be deleted. Disable it instead." % rule_id)
    target.unlink()
    return True


def preview(rule, settings, sample):
    from .detector import Detector
    from .payload import RequestParts

    parts = RequestParts(
        method=sample.get("method", "GET"),
        path=sample.get("path", "/"),
        query=sample.get("query", ""),
        body=sample.get("body", ""),
        cookie=sample.get("cookie", ""),
        user_agent=sample.get("user_agent", ""),
        header=sample.get("header", ""),
        content_length=len(sample.get("body", "")),
        client_ip="198.51.100.23",
    )
    matches = Detector([rule], settings).inspect(parts)
    if not matches:
        return {"matched": False}
    match = matches[0]
    return {"matched": True, "target": match.target, "snippet": match.snippet, "rule_id": match.rule_id}

# SOC-EMPLOYEE-SM
# © 2026 Mohamed Abu Al-Saud Izzat. All rights reserved. @A_Y_TR
import re

MAX_INPUT = 8192
BACKREFERENCE = re.compile(r"\\[1-9]")


def _quantifier_at(pattern, index):
    character = pattern[index]
    if character in "*+":
        return "unbounded"
    if character == "{":
        closing = pattern.find("}", index)
        if closing > index:
            body = pattern[index + 1:closing]
            if not re.match(r"^\d+(,\d*)?$", body):
                return ""
            return "unbounded" if body.endswith(",") else "bounded"
    return ""


def risky(pattern):
    text = str(pattern or "")
    if not text:
        return ""
    if len(text) > 2000:
        return "a pattern longer than 2000 characters"
    if BACKREFERENCE.search(text):
        return "a backreference, which can backtrack exponentially"
    stack = []
    index = 0
    while index < len(text):
        character = text[index]
        if character == "\\":
            index += 2
            continue
        if character == "[":
            closing = index + 1
            while closing < len(text) and text[closing] != "]":
                closing += 2 if text[closing] == "\\" else 1
            index = closing + 1
            continue
        if character == "(":
            stack.append({"quantified": False, "group": True})
            index += 1
            continue
        if character == ")":
            frame = stack.pop() if stack else {"quantified": False, "group": True}
            following = index + 1
            outer = _quantifier_at(text, following) if following < len(text) else ""
            if outer == "unbounded" and frame["quantified"]:
                return "a quantified group that is itself quantified, the classic catastrophic backtracking shape"
            if following < len(text) and _quantifier_at(text, following) and stack:
                stack[-1]["quantified"] = True
            index += 1
            continue
        if character in "*+{":
            if _quantifier_at(text, index) and stack:
                stack[-1]["quantified"] = True
            index += 1
            continue
        index += 1
    return ""


def bounded(value):
    if value is None:
        return ""
    text = str(value)
    if len(text) > MAX_INPUT:
        return text[:MAX_INPUT]
    return text

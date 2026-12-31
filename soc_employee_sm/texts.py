# SOC-EMPLOYEE-SM
# © 2026 Mohamed Abu Al-Saud Izzat. All rights reserved. @A_Y_TR
CATEGORIES = {
    "sqli": {
        "summary": "The request tries to rewrite the database query behind one of the input fields, which is the shape of an SQL injection. The matched fragment contains SQL syntax where a plain value belongs.",
        "action": "Rebuild the queries on this path with prepared statements or an ORM, review the privileges of the database account the site uses, and watch the same source for further attempts.",
        "class": "SQL injection",
        "goal": "reach the database itself through an input field instead of using the application the way it was designed",
        "gain": "read the user and credential tables, modify or delete records, and in some configurations read files from the server",
        "evidence": "SQL syntax such as a UNION SELECT, a quoted boolean expression or a delay function appears in a parameter the application builds a query from",
        "next": "fix the query construction on this path, then confirm the same payload is rejected instead of executed",
    },
    "xss": {
        "summary": "The request tries to plant JavaScript that runs in another visitor's browser, which is cross-site scripting. If the payload is stored and executed, it acts with the visitor's session.",
        "action": "Apply context-aware output encoding on every field that is rendered back, add a Content-Security-Policy that blocks inline and third-party script, and review any field echoed to the page unchanged.",
        "class": "cross-site scripting",
        "goal": "get attacker-controlled JavaScript to execute in the browser of a real visitor",
        "gain": "read session cookies, act as the visitor inside the application, or replace a page with a convincing fake login form",
        "evidence": "script tags, inline event handlers or javascript: URIs appear in a value that the application reflects or stores, sometimes encoded twice to slip past filters",
        "next": "encode the output on this path and confirm the payload renders as text rather than executing",
    },
    "traversal": {
        "summary": "The request tries to leave the web root and read files from the server itself, such as configuration or SSH keys. This is path traversal or local file inclusion.",
        "action": "Stop accepting user-supplied paths, replace them with an allowlist of names, run the service with the least privilege it needs, and keep configuration files outside the web root.",
        "class": "path traversal or local file inclusion",
        "goal": "read files on the server that the application was never meant to expose",
        "gain": "configuration files, credentials, SSH keys and sometimes application source, which usually leads to code execution",
        "evidence": "a sequence of ../ segments, an absolute path such as /etc/passwd, or a stream wrapper such as php:// appears in a parameter that takes a file name",
        "next": "replace the file parameter with an allowlist and confirm the traversal string is rejected",
    },
    "command": {
        "summary": "The request tries to run an operating-system command through an input field. Command injection is the most damaging class here because it moves the problem from the site to the whole server.",
        "action": "Remove the shell call and use the library function instead, run the service account without administrative rights, and check the logs for any command that actually executed.",
        "class": "command injection",
        "goal": "execute operating-system commands through the web application",
        "gain": "read and write files, download tools, and open a persistent way back into the server",
        "evidence": "a shell separator followed by a real command name, a command substitution such as $(...) or backticks, or a network tool pointed at an outside address",
        "next": "remove the shell invocation, then confirm the same input is treated as data",
    },
    "scanner": {
        "summary": "The request comes from an automated scanning tool rather than a browser, which usually means the site is being mapped before an attack.",
        "action": "If the scan is not yours, block the address at the firewall, confirm that no old version or admin path is exposed, and keep future scans on a staging copy.",
        "class": "automated reconnaissance",
        "goal": "map the site, its versions and its weak points before a real attempt",
        "gain": "a shortlist of paths, versions and parameters worth attacking, without touching the application logic yet",
        "evidence": "the user agent names the tool outright, or the request pattern is machine-fast and sequential",
        "next": "decide whether the scan is authorised, then block or allow the source and review what it touched",
    },
    "probe": {
        "summary": "The request targets a file or admin panel that should not be reachable from the internet, such as .env, .git or phpMyAdmin.",
        "action": "Confirm the path is not served publicly, block administrative paths at the edge, and review the permissions on any management console.",
        "class": "sensitive path enumeration",
        "goal": "find a file or console that gives away credentials or control of the site",
        "gain": "environment files, repository history, database consoles or backups, each of which can hand over the whole application",
        "evidence": "a direct request for a well-known sensitive path that a normal visitor never asks for",
        "next": "confirm the path returns nothing useful from outside, then keep it blocked at the edge",
    },
    "malformed": {
        "summary": "The request is malformed or larger than the limit allows, which is either an attempt to bypass a filter or an attempt to exhaust the server.",
        "action": "Set request and header size limits at the edge, review the same source if it repeats, and check any intermediary proxy that might pass malformed requests through.",
        "class": "malformed or oversized request",
        "goal": "slip a payload past a filter with unusual encoding, or consume server resources",
        "gain": "a filter bypass in the best case, a slow or unavailable site in the worst",
        "evidence": "a null byte, control characters, broken percent encoding, an injected header or a body above the configured limit",
        "next": "tighten the limits and confirm the same request is refused cleanly",
    },
    "behaviour": {
        "summary": "This is a behaviour pattern rather than a single payload: repeated attempts from one source inside a short window, on the login page or across the site.",
        "action": "Block the source temporarily, add rate limiting to the login page, and consider a CAPTCHA or account lockout after a number of failures.",
        "class": "brute force or request flood",
        "goal": "guess valid credentials, or keep legitimate visitors away from the site",
        "gain": "access to a real account in the first case, and an unavailable site in the second",
        "evidence": "the number of attempts or requests from one source is far above normal inside the window",
        "next": "block the source, tune the threshold for your traffic, and check the targeted accounts",
    },
    "availability": {
        "summary": "This is not an attack: the application itself is failing, either returning errors or not answering in time.",
        "action": "Open the application log, review the last deployment and the server resources, and make sure the service restarts itself.",
        "class": "service availability",
        "goal": "serve requests normally; the failure is in the application or its host",
        "gain": "nothing for an attacker, but visitors cannot use the site while it lasts",
        "evidence": "5xx responses, timeouts or refused connections from the service behind the proxy",
        "next": "check the application log and the host resources, then confirm the service recovered",
    },
    "upstream": {
        "summary": "The service behind the proxy is not answering correctly: it stopped, it is slow, or it is returning internal errors.",
        "action": "Inspect the service and its log, review resource use and worker count, and enable automatic restarts with an alert on failure.",
        "class": "upstream failure",
        "goal": "serve requests normally; the failure is in the service or its host",
        "gain": "nothing for an attacker, but the site is down for visitors",
        "evidence": "repeated 5xx responses, timeouts or refused connections from the upstream",
        "next": "restore the service and confirm the health check is green again",
    },
}

FALLBACK = {
    "summary": "An unusual request that needs a human review.",
    "action": "Review the event and the requests from the same source.",
    "class": "unclassified activity",
    "goal": "not clear from the available data",
    "gain": "not clear from the available data",
    "evidence": "the request itself is the primary evidence",
    "next": "review the event and the source history",
}

STATE_LABELS = {"open": "Open", "handled": "Handled", "ignored": "Ignored"}
SEVERITY_LABELS = {"low": "Low", "medium": "Medium", "high": "High", "critical": "Critical"}
KIND_LABELS = {"attack": "Attack", "error": "Error"}
VERDICTS = {"malicious": "Confirmed attack", "suspicious": "Needs investigation", "noise": "Low-confidence noise"}


def describe(category):
    return CATEGORIES.get(category, FALLBACK)


def deep(category):
    return CATEGORIES.get(category, FALLBACK)


def count_phrase(number, noun="incident"):
    if number == 1:
        return "1 %s" % noun
    return "%d %ss" % (number, noun)

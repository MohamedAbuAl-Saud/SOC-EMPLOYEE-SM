# SOC-EMPLOYEE-SM
# © 2026 Mohamed Abu Al-Saud Izzat. All rights reserved. @A_Y_TR
TACTICS = (
    "Reconnaissance",
    "Resource Development",
    "Initial Access",
    "Execution",
    "Persistence",
    "Privilege Escalation",
    "Defense Evasion",
    "Credential Access",
    "Discovery",
    "Lateral Movement",
    "Collection",
    "Command and Control",
    "Exfiltration",
    "Impact",
)

TECHNIQUES = {
    "T1595": {"name": "Active Scanning", "tactic": "Reconnaissance"},
    "T1595.002": {"name": "Vulnerability Scanning", "tactic": "Reconnaissance"},
    "T1190": {"name": "Exploit Public-Facing Application", "tactic": "Initial Access"},
    "T1059": {"name": "Command and Scripting Interpreter", "tactic": "Execution"},
    "T1059.007": {"name": "JavaScript", "tactic": "Execution"},
    "T1005": {"name": "Data from Local System", "tactic": "Collection"},
    "T1083": {"name": "File and Directory Discovery", "tactic": "Discovery"},
    "T1110": {"name": "Brute Force", "tactic": "Credential Access"},
    "T1110.001": {"name": "Password Guessing", "tactic": "Credential Access"},
    "T1498": {"name": "Network Denial of Service", "tactic": "Impact"},
    "T1499": {"name": "Endpoint Denial of Service", "tactic": "Impact"},
    "T1071": {"name": "Application Layer Protocol", "tactic": "Command and Control"},
    "T1078": {"name": "Valid Accounts", "tactic": "Defense Evasion"},
    "T1136": {"name": "Create Account", "tactic": "Persistence"},
    "T1098": {"name": "Account Manipulation", "tactic": "Persistence"},
    "T1543": {"name": "Create or Modify System Process", "tactic": "Persistence"},
    "T1543.002": {"name": "Systemd Service", "tactic": "Persistence"},
    "T1543.003": {"name": "Windows Service", "tactic": "Persistence"},
    "T1548.003": {"name": "Sudo and Sudo Caching", "tactic": "Privilege Escalation"},
}

CATEGORY_DEFAULTS = {
    "sqli": "T1190",
    "xss": "T1059.007",
    "traversal": "T1083",
    "command": "T1059",
    "scanner": "T1595",
    "probe": "T1083",
    "malformed": "T1190",
    "behaviour": "T1595",
    "availability": "T1499",
    "upstream": "T1499",
}

RULE_OVERRIDES = {
    "auth-failure": "T1110.001",
    "linux-login-success": "T1078",
    "linux-sudo": "T1548.003",
    "linux-service-change": "T1543.002",
    "win-logon-failure": "T1110.001",
    "win-logon-success": "T1078",
    "win-account-created": "T1136",
    "win-account-deleted": "T1098",
    "win-service-installed": "T1543.003",
    "log-upstream-5xx": "T1499",
    "server-log-error": "T1499",
    "brute-force-login": "T1110.001",
    "console-lockout": "T1110.001",
    "flood-requests": "T1498",
    "probe-wordpress-login": "T1595.002",
    "probe-admin-panel": "T1595.002",
    "probe-backup-file": "T1083",
    "probe-env-file": "T1083",
}


def technique_for(rule_id, category):
    return RULE_OVERRIDES.get(rule_id) or CATEGORY_DEFAULTS.get(category, "")


def describe(technique):
    if not technique:
        return {"id": "", "name": "Unmapped", "tactic": "Unmapped"}
    known = TECHNIQUES.get(technique)
    if known:
        return {"id": technique, "name": known["name"], "tactic": known["tactic"]}
    return {"id": technique, "name": "Unknown technique", "tactic": "Unmapped"}


def valid(technique):
    return technique in TECHNIQUES


def summary(incidents):
    tactics = {name: 0 for name in TACTICS}
    techniques = {}
    for incident in incidents:
        info = describe(incident.get("technique", ""))
        if info["tactic"] in tactics:
            tactics[info["tactic"]] += 1
        entry = techniques.setdefault(info["id"] or "unmapped", {"id": info["id"], "name": info["name"], "tactic": info["tactic"], "count": 0, "severity": ""})
        entry["count"] += 1
        if incident.get("severity") and (not entry["severity"] or incident["severity"] == "critical"):
            entry["severity"] = incident["severity"]
    ordered = sorted(techniques.values(), key=lambda row: row["count"], reverse=True)
    return {
        "tactics": [(name, count) for name, count in tactics.items() if count],
        "techniques": ordered,
        "mapped": sum(1 for row in incidents if row.get("technique")),
        "total": len(incidents),
    }

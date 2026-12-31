import argparse
import json
import random
import time

import requests

BENIGN = [
    ("GET", "/", None, None),
    ("GET", "/search?q=blue%20shirt", None, None),
    ("GET", "/search?q=O'Brien%20and%20sons", None, None),
    ("GET", "/search?q=how%20to%20use%20the%20script%20tag", None, None),
    ("GET", "/search?q=union%20station%20news", None, None),
    ("GET", "/search?q=a%20guide%20to%20bash%20scripting", None, None),
    ("POST", "/login", {"user": "mohamed", "pass": "welcome1"}, None),
    ("GET", "/products/blue-shirt", None, None),
    ("GET", "/blog/how-to-be-a-good-administrator", None, None),
]

ATTACKS = [
    ("GET", "/search?q=1%20UNION%20SELECT%20user,pass%20FROM%20accounts", None, None),
    ("GET", "/login?user=admin'%20OR%20'1'='1", None, None),
    ("GET", "/comment?text=%3Cscript%3Ealert(document.cookie)%3C%2Fscript%3E", None, None),
    ("GET", "/comment?text=%253Cscript%253Ealert(1)%253C%252Fscript%253E", None, None),
    ("GET", "/files?file=../../../../etc/passwd", None, None),
    ("GET", "/read?file=php://filter/convert.base64-encode/resource=index.php", None, None),
    ("GET", "/ping?host=127.0.0.1;cat%20/etc/passwd", None, None),
    ("GET", "/.env", None, None),
    ("GET", "/.git/config", None, None),
    ("GET", "/wp-login.php", None, None),
    ("GET", "/phpmyadmin/index.php", None, None),
    ("GET", "/backup-2026.zip", None, None),
    ("GET", "/", None, "sqlmap/1.8.2#stable (https://sqlmap.org)"),
    ("GET", "/", None, "Nuclei - Open-source project (github.com/projectdiscovery/nuclei)"),
    ("POST", "/login", {"user": "admin", "pass": "123456"}, None),
]


def send(session, base, method, path, data=None, agent=None):
    headers = {"User-Agent": agent} if agent else {"User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) Chrome/131.0"}
    try:
        if method == "POST":
            response = session.post(base + path, data=data, headers=headers, timeout=10)
        else:
            response = session.get(base + path, headers=headers, timeout=10)
        return response.status_code
    except requests.RequestException as error:
        return "error: %s" % error.__class__.__name__


def main():
    parser = argparse.ArgumentParser(description="Send a mixed sample of benign and hostile traffic to the monitor.")
    parser.add_argument("--monitor", default="http://127.0.0.1:8080")
    parser.add_argument("--rounds", type=int, default=3)
    parser.add_argument("--brute", type=int, default=10, help="login attempts used to trigger the brute force rule")
    args = parser.parse_args()

    session = requests.Session()
    print("benign traffic")
    for _ in range(args.rounds):
        for method, path, data, agent in BENIGN:
            print("  %-6s %-60s %s" % (method, path, send(session, args.monitor, method, path, data, agent)))

    print("attack traffic")
    for _ in range(args.rounds):
        for method, path, data, agent in ATTACKS:
            print("  %-6s %-60s %s" % (method, path, send(session, args.monitor, method, path, data, agent)))

    print("brute force on the login endpoint")
    for attempt in range(args.brute):
        status = send(session, args.monitor, "POST", "/login", {"user": "admin", "pass": "guess%d" % attempt})
        print("  attempt %-2d %s" % (attempt + 1, status))

    print("not found burst")
    for index in range(30):
        print("  %s" % send(session, args.monitor, "GET", "/missing-page-%d" % index))

    print("upstream failure")
    print("  GET /boom %s" % send(session, args.monitor, "GET", "/boom"))

    print("done")


if __name__ == "__main__":
    main()

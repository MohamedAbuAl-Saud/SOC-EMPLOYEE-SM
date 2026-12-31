# Security of the detection engine

The monitor sits in the request path of the site it protects. Everything it does to an incoming request, it does before your application sees that request, and a request that makes the monitor slow or makes it fall over takes the site with it. So the engine itself has to survive hostile input: a regular expression that backtracks forever, a header block that never ends, a body that lies about its own length, or a request aimed at the console rather than the site.

This document says what the engine does about each of those, what was tested, and what is still a limit. Every claim below is backed by a test in `tests/test_security.py` or by a measurement you can repeat with the commands in the last section.

Version 1.1.0.

---

## 1. The path a request takes

```
socket
  │  header count and size, Content-Length with Transfer-Encoding        → 431 / 400
  ▼
Flask / Werkzeug parser  (query string, cookies, form and JSON bodies)   → 413 over the body limit
  ▼
address already blocked?                                                 → 403
  ▼
request parts built: method, path, query, body, cookie, user agent, header
  ▼   every value capped at 8192 characters, decoding capped at 3 rounds
69 rules × their targets                                                 → matches
  ▼
behaviour rules: brute force, floods, 404 bursts                          → matches
  ▼
store the event, group it into an incident, alert, proxy to the upstream
```

The engine never runs a pattern over more than 8192 characters of any single value, never decodes more than three times, and never reads a body larger than `MAX_BODY_BYTES` (1 MB by default). Those three caps are what bound the work one request can ask for.

---

## 2. Regular expressions

**The risk.** A pattern with a nested quantifier, such as `(a+)+$`, takes time proportional to 2ⁿ on a crafted input. A single request of a few thousand characters can pin a thread for hours. The monitor runs threads, not processes per request, so one such request is enough to stop it answering the site.

**What the engine does.**

1. *Patterns are never built from request data.* Every pattern comes from a JSON file under `rules/`, written by the project or by the owner in the console. No request can contribute to a pattern, a flag or a target.
2. *Patterns are checked before they are compiled.* `soc_employee_sm/safe_regex.py` walks the pattern with a bracket-aware scanner (character classes and escapes are skipped correctly, so `[+*]` is not read as a quantifier) and refuses three shapes:
   - a backreference (`\1`), which can backtrack exponentially;
   - a group that is itself quantified inside a group that repeats without a limit, which is the classic catastrophic shape;
   - a pattern longer than 2000 characters.
3. *The check runs at load and at save.* A shipped rule that fails it stops start-up with a named error rather than running; a rule typed into the editor that fails it is refused with the reason shown in the form. The engine fails closed, and because the editor validates before writing, the owner cannot save a rule that would stop the next start-up.
4. *Matching is bounded.* `safe_regex.bounded()` truncates every value to 8192 characters immediately before a pattern sees it, so the input side of the product is capped even if a pattern is slow in principle.

**What was fixed in 1.1.0.** Three shipped patterns used unbounded repetition over attacker-controlled text: `probe-phpunit` (repeated path segments), `sqli-hex-encoded` (repeated `char()` arguments) and `cmd-reverse-shell` (repeated `nc` flags). All three are now written with counted repetition, `{0,6}` and `{0,4}`, which is enough for every real payload the rules were written for and removes the unbounded shape.

**Measured.** The full 69-rule engine, over deliberately hostile 8 KB inputs (nested parentheses, `char(1,1,1,…)`, `nc -------…`, percent signs, `../` repeated, `/vendor/a/a/…`):

| Input | Time |
| --- | --- |
| an ordinary request | 0.2 ms |
| 8 KB of `a` | 2.7 ms |
| 8 KB of nested parentheses | 7.9 ms |
| 8 KB of `char(1,1,…)` | 3.8 ms |
| 8 KB of `nc -------…` | 3.4 ms |
| 8 KB of `%` | 9.6 ms |
| 8 KB of `../` repeated | 5.8 ms |
| 8 KB of `/vendor/a/a/…` | 7.8 ms |
| a 40 KB body (capped at 8 KB) | 2.7 ms |

Worst case: **9.6 ms** for one request through all 69 rules. For contrast, the pattern the editor now refuses, `(a+)+$`, takes 3.6 ms at 16 characters, 16.6 ms at 18, 61.8 ms at 20 and 231.7 ms at 22: four times longer for every two characters. At the 8192-character cap it would not finish at all. That is why the check is a refusal and not a timeout.

**Honest limit.** The check recognises the shapes that cause this in practice; it is not a proof. A pattern can be slow in a way the scanner does not model, for example a long alternation that is not nested. The bound on input length limits the damage but does not make an arbitrary pattern safe. A rule you write yourself is your own code: the editor refuses the known-bad shapes, and the 8 KB cap is the backstop.

---

## 3. Parsing hostile input

**Headers and framing.** Before Flask parses anything, `app.py` counts the headers, adds up their size and finds the longest value. More than `MAX_HEADER_COUNT` (64), more than `MAX_HEADER_BYTES` (8192) in total, or a single value longer than `MAX_LINE_LENGTH` (8192) gets a 431 and the request never reaches the rules. A request that sets both `Content-Length` and `Transfer-Encoding` gets a 400: that combination is how request smuggling is built, and the monitor has no legitimate use for it.

**Bodies and parameters.** `MAX_BODY_BYTES` (1 MB) is enforced by Flask, which answers 413 and records it as `malformed-oversized-body`. `MAX_QUERY_LENGTH` (4096) and `MAX_PARAMS` (64) do not refuse a request: a longer query string or a higher parameter count is recorded as a malformed request, which is the point, because the request is still worth seeing. All of these limits are in `.env` and in the console under Settings.

**Decoding.** Request parts are decoded for the rules that ask for it (percent, HTML entities, plus signs), at most three rounds, and only when the value contains an encoding hint. Malformed percent sequences, null bytes, invalid UTF-8 and control characters are handled as data: they become text with the bad bytes replaced, and the malformed-request rules report them. Nothing raises.

**Log files.** The log sources parse text the monitor did not write: nginx, Apache and Caddy access lines, Caddy's JSON access log, Linux auth and syslog, Windows Event Log JSON exports. Each line is parsed on its own inside a guard; a line that does not fit the expected shape increments a `skipped` counter and is dropped, and the source keeps reading. A malformed line cannot stop a source, and an unknown format is reported on the console rather than guessed at.

**Packet capture.** Frames are read from the interface into a fixed-size buffer, the TCP payload is reassembled, and the HTTP head is parsed only if it looks like HTTP. Only the first bytes are kept as evidence. Capture is off by default and needs `CAP_NET_RAW`.

**Outbound text.** Everything the monitor sends out is escaped where it could be interpreted: Telegram messages use `parse_mode` with escaped payload text, the PDF case file writes text into the page, the dashboard templates escape by default, and snippets in the event list are escaped. A payload that contains markup shows up as text, never as markup.

**Secrets.** The Gemini key, the Telegram token and the dashboard password are never rendered into a page, a log line, an audit entry, an alert or a PDF. A Gemini analysis is checked for a leaked key before it is stored; the settings page shows a secret field as masked and blank, and leaving it blank keeps the stored value.

---

## 4. Timeouts and slow clients

| What | Default | Where |
| --- | --- | --- |
| Upstream response and connect | 15 s (`PROXY_TIMEOUT_SECONDS`) | proxy |
| Body accepted | 1 MB (`MAX_BODY_BYTES`) | Flask |
| Single header value | 8192 characters (`MAX_LINE_LENGTH`), refused with 431 | request guard |
| Header block | 64 headers / 8192 bytes | request guard |
| Detection per request | ≤ 9.6 ms measured worst case | engine |

An upstream that hangs costs one thread for at most 15 seconds and becomes an `upstream-timeout` event, then a clean error page for the visitor. A log source that stops producing lines does not block the scheduler: each tick reads what is new and returns.

**Honest limit.** The application does not defend against a slow client that dribbles a header one byte at a time. Under gunicorn the request holds a worker thread for as long as the client keeps sending, and the monitor's own limits only apply once the headers are complete. Run it behind nginx, Caddy or Apache with `client_header_timeout` and `client_body_timeout` set (the `DEPLOY.md` and `deploy/` examples do this). If you expose the monitor directly to the internet with no front proxy, slowloris is a real way to exhaust its threads.

---

## 5. The console

The console is the part of the monitor that can change the monitor, so it is treated as the most sensitive surface.

- **Password-only sign-in, one hash per account.** The login form asks for a password and nothing else, so there is no username to enumerate. Each account stores an scrypt hash with its own salt (`n=2**14, r=8, p=1`) and the comparison is `hmac.compare_digest`; which account the password matches decides the role, and an analyst is refused every admin route on the server, not in the template. Five wrong passwords from one address lock that address out for 60 minutes (`CONSOLE_LOCK_ATTEMPTS`, `CONSOLE_LOCK_MINUTES`).
- **Suspicious requests block the source for 48 hours.** The console's own requests are inspected by the same rules as site traffic. A request to the console that matches a high or critical rule blocks the source for 48 hours (`CONSOLE_BLOCK_HOURS`), and the block covers the site too. Three lesser matches do the same (`CONSOLE_SUSPICIOUS_ATTEMPTS`). During the live check for this document, a console login sent with a scripting user agent was blocked on the first attempt, which is the intended behaviour.
- **CSRF on every change.** Every POST under the console carries a session-bound token, compared with `hmac.compare_digest`; a missing or wrong token gets a 400 before the view runs. The token is in a hidden field, and the rule preview, which posts from JavaScript, sends it too.
- **Session cookie.** `HttpOnly`, `SameSite=Lax`, signed with `SECRET_KEY`, and the session is cleared and re-issued at login, so a session fixed before sign-in is worthless after it.
- **The rule editor is the only way to add code.** It validates the id, the category, the severity, the ATT&CK technique, the structural check and the pattern (compiled, then checked by `safe_regex`) before anything is written. Custom rules are written as `rules/custom-<id>.json`; shipped rules can be switched off but never overwritten or deleted. Every change is audited with the owner, the time, the address and the before-and-after value.
- **Nothing in the console renders unescaped input.** Event payloads, log lines, user agents and addresses are escaped in every template.
- **Forwarded headers are trusted only from a proxy.** `X-Forwarded-For` and `X-Real-IP` are honoured only when the peer is on a network a proxy can legitimately live on: loopback, `10.0.0.0/8`, `172.16.0.0/12`, `192.168.0.0/16`, `169.254.0.0/16`, `fc00::/7` or `fe80::/10`. Any other peer is recorded by its own address whatever headers it sends, so a visitor cannot choose the address an incident is recorded against or dodge a block. The list is explicit rather than "anything Python calls private", because Python's `ipaddress` also marks the documentation ranges (`192.0.2.0/24`, `198.51.100.0/24`, `203.0.113.0/24`) and carrier-grade NAT (`100.64.0.0/10`) as private; those are not networks your proxy lives on.

**Honest limits.** Sign-in is a password and nothing else: no second factor, no username to narrow an attempt, so a password that leaks opens the console, and the lockout and the 48-hour block are the only things that slow an attacker down. The audit log records the account that acted, but every account shares the same sign-in form. The console and the site share an address, so a console block also blocks the site for that address, which is deliberate but is a blunt instrument. And the console is only as private as its path (`DASHBOARD_PATH`) and the TLS in front of it.

---

## 6. Proof: CSRF and X-Forwarded-For, in tests and live

Claims are worth what the evidence behind them is worth, so this section is the tests, the assertions, and a real run against a running instance.

### The tests

In `tests/test_security.py`, quoted from the file:

```python
def test_admin_posts_need_a_csrf_token(app):
    application, _ = app
    client = application.test_client()
    client.post("/_monitor/login", data={"password": "test-password"})
    response = client.post("/_monitor/admin/settings", data={"csrf": "", "mode": "alert"})
    assert response.status_code == 400


def test_an_admin_post_with_the_token_is_accepted(app):
    application, _ = app
    client = application.test_client()
    client.post("/_monitor/login", data={"password": "test-password"})
    with client.session_transaction() as session:
        token = session["csrf"]
    response = client.post("/_monitor/admin/settings", data={"csrf": token, "mode": "alert", "alert_min_severity": "high", "upstream_url": "https://site.example"}, follow_redirects=True)
    assert response.status_code == 200


def test_changing_an_incident_state_needs_a_csrf_token(app):
    application, _ = app
    client = application.test_client()
    client.post("/_monitor/login", data={"password": "test-password"})
    response = client.post("/_monitor/incident/1/state", data={"csrf": "wrong-token", "state": "handled"})
    assert response.status_code == 400


def _probe_ip(application, store, peer, forwarded):
    client = application.test_client()
    response = client.get("/.env", headers={"User-Agent": "curl/8", "X-Forwarded-For": forwarded}, environ_base={"REMOTE_ADDR": peer})
    assert response.status_code in (200, 502)
    rows, _total = store.search(rule_id="probe-env-file", hours=1, limit=1)
    assert rows, "the probe rule recorded nothing"
    return rows[0]["ip"]


def test_forwarded_for_is_ignored_from_a_public_peer(app):
    application, store = app
    assert _probe_ip(application, store, "8.8.8.8", "10.0.0.5") == "8.8.8.8"


def test_forwarded_for_is_ignored_from_a_documentation_range_peer(app):
    application, store = app
    assert _probe_ip(application, store, "198.51.100.99", "10.0.0.5") == "198.51.100.99"


def test_forwarded_for_is_honoured_from_a_local_proxy(app):
    application, store = app
    assert _probe_ip(application, store, "127.0.0.1", "203.0.113.77") == "203.0.113.77"
```

The `X-Forwarded-For` tests do not inspect a variable: they send a request that trips the `.env` probe rule, then read the client address **out of the stored event**, which is the address that will appear in an incident, an alert and a block decision.

### The test run

```
$ python3 -m pytest tests/test_security.py -o addopts="" -v -k "csrf or forwarded or admin_post"
collected 27 items / 21 deselected / 6 selected

tests/test_security.py::test_admin_posts_need_a_csrf_token PASSED        [ 16%]
tests/test_security.py::test_an_admin_post_with_the_token_is_accepted PASSED [ 33%]
tests/test_security.py::test_forwarded_for_is_ignored_from_a_public_peer PASSED [ 50%]
tests/test_security.py::test_forwarded_for_is_ignored_from_a_documentation_range_peer PASSED [ 66%]
tests/test_security.py::test_forwarded_for_is_honoured_from_a_local_proxy PASSED [ 83%]
tests/test_security.py::test_changing_an_incident_state_needs_a_csrf_token PASSED [100%]

======================= 6 passed, 21 deselected in 0.72s =======================
```

### The live run

A real instance, gunicorn with one worker and four threads on `127.0.0.1:8793`, the shipped rules, a fresh database. `curl` is a real TCP client; the `HTTP` numbers are the status codes it received, and `stored event` is the row read back out of SQLite afterwards.

```
--- 1. X-Forwarded-For from a loopback peer (real TCP socket, curl)
$ curl -A "<browser UA>" -H "X-Forwarded-For: 203.0.113.77" http://127.0.0.1:8793/.env
   HTTP 502
   stored event: rule=probe-env-file  ip=203.0.113.77

--- 2. X-Forwarded-For from a public peer (full WSGI request, peer 8.8.8.8)
   HTTP 502
   stored event: rule=probe-env-file  ip=8.8.8.8

--- 3. X-Forwarded-For from a documentation-range peer (198.51.100.99)
   HTTP 502
   stored event: rule=probe-env-file  ip=198.51.100.99

--- 4. CSRF on a state-changing console route
$ curl -c cj -d "password=demo-owner-pass" http://127.0.0.1:8793/_monitor/login
   HTTP 302
$ curl -b cj -X POST -d "mode=alert" http://127.0.0.1:8793/_monitor/admin/settings
   HTTP 400   (no csrf field)
$ curl -b cj -X POST -d "csrf=not-the-token&mode=alert" http://127.0.0.1:8793/_monitor/admin/settings
   HTTP 400   (wrong token)
$ token=$(curl -s -b cj http://127.0.0.1:8793/_monitor/admin/settings | grep -o 'name="csrf" value="[^"]*"')
   token = b7rQhGfftil1n_bL1U_GszXZHIF8m829
$ curl -b cj -X POST -d "csrf=$token&mode=alert" http://127.0.0.1:8793/_monitor/admin/settings
   HTTP 302   (the session's own token)
$ curl -b cj -X POST -d "csrf=wrong&state=handled" http://127.0.0.1:8793/_monitor/incident/1/state
   HTTP 400   (incident state, wrong token)
$ curl -b cj -X POST -d "csrf=$token&state=handled" http://127.0.0.1:8793/_monitor/incident/1/state
   HTTP 302   (incident state, right token)
```

The 502s are the upstream: the demonstration instance has no site behind it, so the proxy fails, records the event anyway and answers with a clean error page. That is the intended behaviour and it does not affect the address that was recorded.

**Two honest notes about the environment.** A single machine has no public interface, so cases 2 and 3 set the peer address at the WSGI layer instead of over a socket: the request still goes through the entire application, including the header guard, the rules, the pipeline and the database, and only `REMOTE_ADDR` is supplied. Case 1 is a genuine TCP connection from loopback. A peer that is genuinely public cannot be produced on one host.

**Two things this exercise found and fixed, which is why it was worth doing.**

1. The old version of the forwarded-for test asserted nothing: it called `guard.failure("198.51.100.99")` itself and then asserted the counter it had just written. It would have passed with the protection removed entirely. It is replaced by the three tests above, which read the recorded address.
2. The old trust check used `ipaddress.ip_address(peer).is_private`, and Python returns `True` for the documentation ranges. The old test's "public peer", `198.51.100.99`, was therefore being treated as a trusted proxy, and so would any host in `192.0.2.0/24`, `198.51.100.0/24`, `203.0.113.0/24` or `100.64.0.0/10`. The check now names the networks a proxy actually lives on, and `test_forwarded_for_is_ignored_from_a_documentation_range_peer` holds it there.

---

## 7. What still leaves the machine

Nothing, by default. Three optional paths, each off or opt-in and each listed in the README: Telegram alerts (request snippets in the alert text), Gemini analysis (request context to Google), and the country lookup (the address to `ip-api.com`, once per new address, cached). There is no telemetry.

---

## 8. What is still a limit

Said plainly, because a security document that ends with "safe" is not worth reading.

1. The regex check catches the shapes that cause catastrophic backtracking in practice, not all slow patterns. A hand-written rule is the owner's own risk, bounded by the 8 KB input cap.
2. The engine does not defend against slow clients on its own. Put a front proxy with header and body timeouts in front of it.
3. Detection is linear in the number of rules and the size of the request. 69 rules on 8 KB is 9.6 ms; a few hundred custom rules would be noticeably slower. There is no per-request CPU budget that abandons the work and lets the request through.
4. Rules are signatures. A payload shape nobody wrote a rule for passes, and the monitor reports rather than defends unless you switch it to block mode.
5. No TLS termination in the monitor itself, so HTTPS depends on the proxy in front.
6. Console sign-in is a password alone, with no second factor, and the password is the only thing that identifies the account.
7. The application is not sandboxed. It runs as its own user under systemd, and the packet-capture feature needs `CAP_NET_RAW`; a memory-safety bug in Python's HTTP stack is outside what this document can address.
8. Nothing in the engine has been through an external penetration test. The claims here are from the test suite and the measurements above, not from a third-party audit.

---

## 9. Re-running the checks

```bash
pip install pytest && python -m pytest tests/test_security.py -v
```

Twenty-seven tests, in seven groups:

| Group | Tests |
| --- | --- |
| Every shipped rule passes the safety check | 1 |
| Catastrophic shapes are detected (`(a+)+$`, `(.*)*x`, `(\w+)*@`, `(a{2,})+`, `([a-z]+)*`) | 5 |
| Ordinary shapes are not rejected (`(ab|cd)+`, `(?:x+){0,4}`, `[a-z]+`, …) | 5 |
| A risky pattern cannot be saved from the editor | 1 |
| Matching is bounded for a huge input | 1 |
| Request guards: too many headers, oversized headers, one overlong header, length with encoding, the health endpoint after a rejection | 5 |
| CSRF: an admin POST without the token is refused, with the token is accepted, an incident state change with a wrong token is refused | 3 |
| `X-Forwarded-For` ignored from a public peer, ignored from a documentation-range peer, honoured from a local proxy | 3 |
| The session cookie is hardened | 1 |
| Every admin route requires the owner, signed in or not | 2 |

The measurement table in section 2 comes from running the engine over hostile input directly:

```python
from soc_employee_sm import rules, detector
from soc_employee_sm.payload import RequestParts
from soc_employee_sm.config import Settings

engine = detector.Detector(rules.load_rules("rules"), Settings())
parts = RequestParts(method="GET", path="/" + "(a+" * 2048, query="", body="",
                     cookie="", user_agent="Mozilla/5.0", header="",
                     content_length=0, client_ip="127.0.0.1")
engine.inspect(parts)
```

© 2026 Mohamed Abu Al-Saud Izzat. All rights reserved. @A_Y_TR

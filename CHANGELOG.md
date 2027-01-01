# Changelog

All notable changes to SOC-EMPLOYEE-SM. The version in `soc_employee_sm/version.py`, `pyproject.toml` and the Docker image tag move together.

## 1.1.2 — 2027-01-01

The setup stops echoing secrets, and the admin password is generated unless you type one.

- A bot token, a Gemini key and a password are now read through `getpass` at the setup questions, so nothing typed at them appears on screen. Until now the token and the key were typed in clear text, even though the summary said they were not printed.
- Press Enter at the admin password question and the setup generates a 24-character password, writes it to `.env` as `ADMIN_PASSWORD` and prints it once at the end, so a new installation never ends with the admin section open. A typed password is still checked for 12 characters, and re-running the setup with an existing one keeps it.
- The Telegram chat id is asked as ordinary text: it is an identifier, not a secret, so you can see what you typed.
- Three tests added for the echo, the generated password and a short one. 439 in total.

## 1.1.1 — 2026-12-31

Setup, and one place to change every value afterwards.

**First run**

- `python3 run.py` with no `.env` now asks the setup questions itself: the site address, the port (a yes/no for 8080, then a number if you say no), the Telegram bot token and chat id, the Gemini key, the console path, the console sign-in password, the admin password, the alert ceiling, the cooldown, the exempt addresses, the retention window and the timezone.
- Every answer is checked before anything is written: URL shape, port range 1 to 65535, bot token shape, chat id shape, `AIza` for the Gemini key, a console path that is not a reserved word, an admin password of at least 12 characters, addresses and ranges parsed with `ipaddress`, an IANA timezone. A wrong answer is explained and asked again; nothing is written until all of them pass.
- Tokens, keys and passwords are typed without echo and are never printed back. `.env` is written with mode 600. Only `SECRET_KEY` and `SITE_KEY` are generated; every value the setup asked for is the one that was typed.

**Three ways to change a value**

- `.env` directly, `soc-employee-sm settings` in the terminal, or the admin page in the browser. The admin page writes the connection values back to `.env`, so the file always shows what the tool is using.
- `soc-employee-sm settings` prints every current value with the bot token, the Gemini key and the admin password masked to their first four characters; `soc-employee-sm settings KEY=VALUE` changes one; `soc-employee-sm setup` asks every question again. The admin page shows the same list with the same masks.
- Which values need a restart is stated in the README, in the developer guide, on the admin page (a red line naming what is pending) and by the settings command: `LISTEN_HOST`, `LISTEN_PORT`, `DASHBOARD_PATH`, `DATABASE_PATH`, `RULES_DIR`, `SECRET_KEY`, `TIMEZONE`. Everything else applies on the next request or the next alert.

**The admin section has its own password**

- `ADMIN_PASSWORD` in `.env` is asked for before `/admin` opens, on top of the console sign-in. Five wrong entries end the session, every attempt is audited, and changing the password from the page keeps the current session open. An installation with no `ADMIN_PASSWORD` keeps the admin section closed and says how to set one.

**New settings**

- `ADMIN_PASSWORD`, `ALERT_MAX_PER_HOUR` (20 by default) and `LOG_RETENTION_DAYS` (30, `0` keeps everything), `EXEMPT_IPS`, `TIMEZONE`, and `RULE_COOLDOWN_SECONDS` now defaults to 60.
- `ALERT_MAX_PER_HOUR` is a global ceiling on Telegram messages: past it the monitor keeps counting and stops sending, so a flood cannot get the bot throttled.
- `EXEMPT_IPS` takes addresses and ranges; a request from one is forwarded without a rule seeing it, is never alerted and is never blocked.
- Retention prunes only closed cases, and never an open incident. The previous "nothing is deleted automatically" claim is now "nothing is deleted while it is open".
- `TIMEZONE` sets the clock of the digest and the console, and is applied at start.

**Elsewhere**

- The terminal interface's settings view writes a connection value to `.env` and masks secrets the same way the admin page does.
- `install.sh` asks for the admin password and writes `ADMIN_PASSWORD` and `TIMEZONE`.
- New `soc_employee_sm/setup.py`; `tests/test_setup.py` adds 39 tests. 436 in total.

## 1.1.0 — 2026-12-31

Four additions that turn alerting into a SOC workflow. Everything from 1.0.1 stays: the licence, the copyright line, no automatic deletion, password-only sign-in.

**Raw packet capture**

- Off by default. Reads frames from the interface, rebuilds HTTP requests out of TCP payloads, runs the same 69 rules over them and records the first bytes of the packet as evidence.
- Needs root or `CAP_NET_RAW`, Linux only. When it cannot start the console says why and everything else keeps running.
- A packet-level hit becomes an incident with its capture evidence attached, shown on the incident page.

**Rule editor**

- Create, edit, disable and delete detection rules from the console: id, name, category, severity, ATT&CK technique, where to look, a regular expression or a structural check, and a description.
- Validation before saving, a preview against a sample request, writes `rules/custom-<id>.json` in the shipped format, reloads the engine live, and audits every change.
- Shipped rules can be disabled, never overwritten or deleted.

**MITRE ATT&CK**

- All 69 shipped rules carry a technique, and log-derived incidents carry one too.
- The incident page shows the technique, its name and its tactic; the PDF prints it on the cover and in the indicators; a new ATT&CK view groups incidents by tactic and by technique.

**Security of the detection engine**

- New `docs/security.md`: what the engine does with hostile input, what was measured, what is still a limit.
- Regex safety: a bracket-aware scanner refuses backreferences, nested unbounded quantifiers and oversized patterns at load and at save, and every value is capped at 8192 characters before a pattern sees it. Three shipped rules (`probe-phpunit`, `sqli-hex-encoded`, `cmd-reverse-shell`) were rewritten with counted repetition. Worst case measured: 9.6 ms for one request through all 69 rules.
- Request guards: a header block over 64 headers, 8192 bytes or one value over 8192 characters is refused with 431; `Content-Length` with `Transfer-Encoding` is refused with 400 as a smuggling attempt. New settings `MAX_HEADER_COUNT`, `MAX_HEADER_BYTES`, `MAX_LINE_LENGTH`.
- The console: CSRF token on every change (form field or `X-CSRF-Token`), `HttpOnly` and `SameSite=Lax` session cookie.
- `X-Forwarded-For` and `X-Real-IP` are honoured only from loopback, `10/8`, `172.16/12`, `192.168/16`, `169.254/16`, `fc00::/7` or `fe80::/10`. The previous check used `ipaddress.is_private`, which also accepts the documentation ranges and carrier-grade NAT, so a peer in those ranges could choose the address an incident was recorded against.
- 27 new tests in `tests/test_security.py`, including three that read the recorded client address out of the database rather than trusting a variable.
- `tests/test_hygiene.py` fails the suite if a shipped configuration file, sample script, test or deploy example names a real website as `UPSTREAM_URL`, or if a personal deployment address appears outside `deploy/SETUP-VERCEL.md`. `deploy/docker-compose.yml` now uses a placeholder, and `DEVELOPER.md` states the rule with the local dummy-upstream recipe.

**Host and Windows log sources**

- Linux auth and syslog: failed logins, successful logins, sudo commands and service changes, each normalised into the same pipeline.
- Windows Event Log: 4624, 4625, 4720, 4726, 4732 and 7045 read from a JSON-lines export, with the setup documented in `docs/windows-events.md`.
- Each source has its own switch, and the status page shows which are live, which files are missing and why a source is off.

**The console is the control centre**

- A settings page now covers every tunable value: mode, thresholds, console lockout, address blocking, log sources, packet capture, analysis, reporting and service settings, each with the current value, help text and validation.
- Changes apply immediately and are written to the audit log. Only the values the console needs to start (bind address, port, database path, rules path, session key, Telegram token and chat id, Gemini key, site key) stay in `.env`, and the page lists them with their state so the whole picture is visible without a terminal.
- The status page gained a "What is running" table: web proxy, server logs, Windows events, packet capture, last event, alerts sent.

**Terminal interface**

- `soc-employee-sm console` opens a keyboard-driven interface over SSH with the same data as the web console: incidents with their technique and action keys, the event stream, the state of every source, and the settings list with in-place editing.
- It reads and writes the same database and settings overrides, so a change made in one interface appears in the other and is audited the same way. `--once` prints a snapshot; without a TTY, or in a terminal that is too small, it prints that snapshot instead of failing. Standard library only.

**Requirements and compatibility**

- A requirements section in the README and in `docs/requirements.md`, with the minimum and the recommended figures, and the same facts shown in the console under System status.
- The installer detects apt, dnf, yum or zypper, checks memory, disk, Python 3.10+ and the architecture, and stops with a plain message when something is missing.
- Access logs: nginx, Apache, any combined format and Caddy's JSON log, chosen in the console; an unknown line is skipped, never fatal.
- Documented support for x86_64 and arm64, systemd or Docker, Python 3.10 and newer, and any current browser including a phone.

**Gemini key in the wizard**

- A guided, skippable step that explains what the key is, links to Google AI Studio, lists the six steps to create one, and checks it with a real call before continuing.
- The key is never printed back and is written only to `.env`. It can be added or replaced later from the console settings page, where it is stored masked.

**Tests**

- 367 tests, including 71 new ones for the features above.

## 1.0.1 — 2026-12-31

The product is named SOC-EMPLOYEE-SM, and the console signs in with a password alone.

**Name**

- The product is SOC-EMPLOYEE-SM everywhere a person sees it: page titles, header, footer, the PDF case file, the Telegram alert and digest headers, the README and the guides.
- On the server: the service is `soc-employee-sm.service`, the command is `soc-employee-sm`, the install directory is `/opt/soc-employee-sm`, and the archive unpacks to `soc-employee-sm/`.
- The copyright line is unchanged.

**Sign-in**

- The console has one field: the password. Type it and sign in, no username. The owner account, team accounts and the audit trail all work the same way, and the installer no longer prints a username.
- Team accounts created in the admin console sign in with their own password the same way; the audit trail records which account the password opened.

**Setup, service and console protection

**Guided setup**

- `install.sh` is a six-step wizard in English: the site to protect, the Telegram bot token (what it is and where to get it from @BotFather), the chat id (read from the bot automatically, with a manual fallback), the console path the operator chooses, the console password, and one yes/no for the SOC analyst team.
- Every optional question accepts Enter and falls back to a safe default. `--yes` runs the whole install without questions; `--path`, `--password`, `--telegram-token`, `--chat-id`, `--gemini-key` and `--analyst` set the same answers from the command line.

**Service**

- The installer writes and enables a systemd unit, `soc-employee-sm.service`, that starts on boot and restarts on failure. The monitor's log is in `journalctl -u soc-employee-sm`; `screen` stays a manual alternative for watching it.
- `soc-employee-sm` is installed in `/usr/local/bin`: `status`, `password`, `path`, `unblock`, `logs`, `restart`, `stop`, `start`.

**Console path**

- The console answers on the path chosen at install time (`DASHBOARD_PATH`), and `soc-employee-sm path my-console` moves it later without editing files.

**Password command**

- `soc-employee-sm password` asks for the new password twice, updates the account and `.env` immediately, and writes the change to the audit log. No restart.

**Console protection**

- Five wrong passwords from one address lock it out of the console for an hour. A correct password does not skip the lock.
- Suspicious activity blocks the address for 48 hours: three attempts while locked, or a request against the console that matches a detection rule at high or critical severity. The block also applies to the protected site, appears under Address blocking, and can be lifted there.
- Both outcomes are recorded as incidents, alert on Telegram, and are written to the audit log. The policy is shown on the system status page.

**Alert switches**

- A new admin screen turns each alert type on or off, per detection category and per severity. The switches gate the console inbox and the Telegram bot together: a muted type is still detected and stored, it just stops raising an alert.
- The inbox shows how many incidents the current switches hide, with a one-click view of everything.

**Nothing is deleted automatically**

- Retention pruning is gone. Events, incidents, findings, alerts, blocks and audit entries stay until the owner deletes them.
- The only deletion path is the owner's Delete button on an incident or an event, which requires typing DELETE and is written to the audit log. Analysts cannot delete anything.
- Log watching stores file offsets so restarts never duplicate or drop lines; nothing rotates or truncates a log.

**Full-detail incident page**

- Every event now stores the request as received: full URL with the query string, the headers, and the body up to 4 KB, alongside the method, path, user agent and timestamp.
- The incident page is a complete case: Source (address, country, first and last seen, user agents, other events from that address), Detection (rule, name, category, severity, where it matched and why it fired), The request as received in a copyable block with the evidence fragment, Related activity from the same source grouped by rule over seven days, Action taken (logged or blocked, the escalation result, the block and its expiry, the report link), the four analyst stages, the timeline, and the owner's delete control.
- The PDF case file gained the same sections: the raw request captured verbatim, the evidence fragment, and an Action taken table with the block expiry and the related-activity count.

**Tests**

- 287 tests, including the lockout, the 48-hour block, the alert switches, the deletion path, the full-detail incident page and the guarantee that no code path prunes records.

## 1.0.0 — 2026-12-31

First public release of SOC-EMPLOYEE-SM, distributed as a single archive with a one-command installer.

**Detection**

- 69 rules in seven documented JSON files: SQL injection (9), cross-site scripting (10), path traversal and file inclusion (6), command injection (6), scanners (9), probe paths (12), malformed and oversized requests (8).
- Structural checks for null bytes, control characters, broken percent encoding, parameter floods, overlong queries, header injection, oversized bodies and double-encoded payloads.
- Behaviour rules with sliding windows: login brute force, request floods, 404 bursts.
- Payload decoding up to three rounds, so encoded and double-encoded attacks match the same rules as plain ones.

**Product**

- Reverse proxy pass-through with streamed responses, multiple `Set-Cookie` headers, gzip untouched, forwarded client IPs.
- `alert` mode by default; `block` mode with a configurable severity floor.
- Incidents: grouping by rule and client inside a window, severity escalation, timeline, handled/ignored/open states, country lookup.
- Availability coverage: upstream 5xx grouping, timeouts and refused connections with clean error pages, background health checks with down and recovery alerts, browser error reporting endpoint.
- Telegram alerts labelled attack or error, per-incident cooldown with grouped suppressed counts, daily digest with counts, top incidents, open items and downtime.
- Gemini analysis in English with cache, hourly cap, hard timeout, secret redaction and clean degradation to rule-only alerts.
- Dashboard with password login, open incidents by severity, filterable event log, event and incident pages.

**Packaging**

- Docker image and compose file, one `.env` with `SETTINGS_VERSION=1`, `pyproject.toml` metadata, MIT licence.
- Integration guides for Docker Compose, nginx, Apache, Node/Next.js, Flask/Django and PHP.
- 281 tests, sample traffic for every detection, a benchmark script, demo site and screenshots.

© 2026 Mohamed Abu Al-Saud Izzat. All rights reserved. @A_Y_TR

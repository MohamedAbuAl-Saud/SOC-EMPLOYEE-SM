# Changelog

All notable changes to SOC-EMPLOYEE-SM. The version in `soc_employee_sm/version.py`, `pyproject.toml` and the Docker image tag move together.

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

# Developer guide

This file is for the person maintaining the code. It explains the modules, the rule format, the settings and the places that are meant to be extended.

## What the service does

SOC-EMPLOYEE-SM is a reverse proxy with a detection engine in front of it. Each request is normalised, matched against documented rules, grouped into an incident, explained, alerted and stored. The protected application never changes.

## Request flow

1. The request arrives on the monitor port.
2. It is split into parts: path, query string, body, cookies, user agent and headers.
3. Each part is decoded up to three times (percent encoding and HTML entities) so encoded payloads are seen as text.
4. Pattern rules run over those variants; structural checks run first (null bytes, control characters, broken encoding, header injection, size limits).
5. Behaviour rules count requests per address in sliding windows.
6. Every hit becomes an event. Events with the same rule and source inside the incident window join one incident.
7. The escalation policy decides whether the incident is worth an alert and a report.
8. The four analyst stages write their findings onto the incident.
9. The notifier sends the alert and the digest; the dashboard and the PDF read the same records.

## Modules

| File | Responsibility |
| --- | --- |
| `run.py` | Development entry point. |
| `soc_employee_sm/wsgi.py` | Production entry point for gunicorn. |
| `soc_employee_sm/console_guard.py` | Console lockout after wrong passwords and the 48-hour block for suspicious sources. |
| `soc_employee_sm/alertpolicy.py` | Per-category and per-severity alert switches, shared by the console inbox and Telegram. |
| `soc_employee_sm/attack.py` | The ATT&CK technique map, the tactic order and the summary used by the ATT&CK view. |
| `soc_employee_sm/rulebook.py` | Validation, saving, previewing and deleting custom rules written by the rule editor. |
| `soc_employee_sm/settings_registry.py` | Every setting the console can change, grouped, with its label and help text. |
| `soc_employee_sm/packets.py` | Raw packet capture, HTTP reconstruction and the evidence kept on an event. |
| `soc_employee_sm/sources.py` | Normalisers for Linux auth and syslog lines and Windows Event Log records. |
| `soc_employee_sm/manage.py` | The maintenance command behind `soc-employee-sm`: password, console path, status, unblock. |
| `soc_employee_sm/config.py` | Loads and validates `.env`. Every new setting is added here and in `.env.example`, and to the guided installer when it belongs in the wizard. |
| `soc_employee_sm/live_settings.py` | Mutable wrapper so the admin console can change settings without a restart. |
| `soc_employee_sm/app.py` | Application factory, request pipeline, proxy routes, error handling. |
| `soc_employee_sm/proxy.py` | Forwards requests upstream, streams responses, classifies upstream failures. |
| `soc_employee_sm/payload.py` | Request parts, decoding variants, snippet sanitising. |
| `soc_employee_sm/rules.py` | Loads and validates rule files. |
| `soc_employee_sm/detector.py` | Runs active rules over a request and returns matches. |
| `soc_employee_sm/checks.py` | Structural checks. |
| `soc_employee_sm/state.py` | Sliding windows for brute force, floods and 404 bursts. |
| `soc_employee_sm/events.py` | Event record and helpers. |
| `soc_employee_sm/storage.py` | SQLite: events, incidents, findings, accounts, audit, rule switches, settings overrides, blocks, geo cache. The only deletes are `delete_event` and `delete_incident`, both reached from the owner's Delete button. |
| `soc_employee_sm/pipeline.py` | `record()`: store, group, escalate, queue the analysts, alert. |
| `soc_employee_sm/analysts.py` | Escalation policy and the four analyst stages. |
| `soc_employee_sm/notifier.py` | Alert formatting, cooldown, grouped counts, Telegram transport. |
| `soc_employee_sm/analysis.py` | Gemini analysis with cache, hourly cap, timeout and secret redaction. |
| `soc_employee_sm/digest.py` | Daily summary and its scheduler. |
| `soc_employee_sm/health.py` | Site health checks, down and recovery alerts. |
| `soc_employee_sm/geoip.py` | Country lookup in the background, cached. |
| `soc_employee_sm/blocklist.py` | Optional address blocking with expiry and safety exclusions. |
| `soc_employee_sm/accounts.py` | Accounts, scrypt password hashing, roles and permissions. |
| `soc_employee_sm/audit.py` | Append-only audit log. |
| `soc_employee_sm/admin.py` | Admin console routes. |
| `soc_employee_sm/dashboard.py` | Login, overview, incidents, events, browser report endpoint, PDF route. |
| `soc_employee_sm/report.py` | PDF case file. |
| `soc_employee_sm/texts.py` | English wording for each attack category. |
| `soc_employee_sm/version.py` | Version and settings version. |

## Adding a rule

1. Open the matching file in `rules/`.
2. Add an entry with `id`, `name`, `severity`, `description` and either `pattern` or `structural`.
3. Add a true-positive test and a benign near-miss test in the matching `tests/` file.
4. Run the suite. A rule without both tests is not finished.

Rules reload on restart. To disable one at runtime use the admin console; the switch is stored and applied immediately.

Avoid bare keywords: `union`, `script` or `admin` on their own produce noise. Anchor them to context such as a quote, a bracket, a separator or a full path.

## Tuning

- `ALERT_MIN_SEVERITY` sets the alert floor; `RULE_COOLDOWN_SECONDS` groups repeats.
- `INCIDENT_WINDOW_MINUTES` decides when a returning source opens a new incident.
- `BRUTE_FORCE_THRESHOLD`, `FLOOD_THRESHOLD`, `NOTFOUND_THRESHOLD` bound the behaviour rules.
- `AUTO_CLOSE_MINUTES` closes incidents that never cleared the escalation bar.
- `IP_BLOCKING_ENABLED`, `IP_BLOCK_THRESHOLD`, `IP_BLOCK_MINUTES` control blocking; private ranges are never blocked.

Run in `MODE=alert` for a week before considering `MODE=block`.

## AI analysis

- The key lives only in `.env` (`GEMINI_API_KEY`) and is never logged; anything that looks like a key in the model output is replaced with `[redacted]`.
- Without a key, an invalid key, an exhausted quota or a timeout, alerts still go out and say the analysis is off. The request path is never blocked by the model.
- Results are cached per payload, capped per hour (`AI_MAX_CALLS_PER_HOUR`) and bounded by `AI_TIMEOUT_SECONDS`.
- Model output is treated as data: escaped before display, and it never changes the verdict or the routing.

## Tests

```bash
pip install pytest && python -m pytest
```

The suite covers each rule with a true positive and a benign neighbour, proxy pass-through, upstream failures, alert formatting and grouping, AI cache and failure paths, incident grouping and escalation, digest maths, health checks, browser reports, accounts and permissions, rule toggles, settings, audit, PDF export and address blocking.

## Never point a demo at a real site

**The rule: a demo, a test, a screenshot session or a shipped example never names a real website as `UPSTREAM_URL` or `SITE_URL`. Use a local dummy upstream.** There is no exception for a site you own, and none for "just one request".

Why it is a hard rule rather than a preference:

- The monitor forwards real traffic. Every request that reaches a demo instance is proxied to whatever `UPSTREAM_URL` says, payloads included, so a demo that names a live site sends live attack traffic to that site.
- The health checker runs on its own. `HEALTH_CHECK_ENABLED` defaults to true, and the thread fetches `UPSTREAM_URL + HEALTH_CHECK_PATH` as soon as the app starts and every `HEALTH_CHECK_INTERVAL_SECONDS` (60 by default) after that. A demo left running for half an hour makes about thirty requests to that site with nobody touching it.
- A successful check leaves no local trace. Only a site going down or coming back is recorded, so a demo that quietly polls somebody's site looks clean in its own database and in its own logs.
- Environment variables beat `.env`. `UPSTREAM_URL` in the shell of a one-off `gunicorn` command overrides the file, so check both before starting an instance.

How to run a demo instead:

```bash
# 1. a local dummy site to stand in for the real one
python3 samples/demo_site.py > /tmp/demo-site.log 2>&1 &   # listens on 127.0.0.1:9000

# 2. the monitor, pointed at it, with the health checker off
UPSTREAM_URL=http://127.0.0.1:9000 HEALTH_CHECK_ENABLED=false \
python3 -m gunicorn --workers 1 --threads 4 --bind 127.0.0.1:8080 soc_employee_sm.wsgi:app
```

`tests/test_hygiene.py` enforces the rule for everything that ships: it fails the suite if any configuration file, sample script, test or deploy example names an upstream that is not loopback, a compose service name or a reserved `.example` host, and it fails if a personal deployment address appears outside `deploy/SETUP-VERCEL.md`. If you need a demo against a real site for a specific reason, ask the owner first, in writing, and never for a test.

## Before you deploy

- One worker process only: counters, cooldowns and caches live in memory. Raise threads, not workers.
- SQLite suits one site. Prune with `EVENT_RETENTION_DAYS`.
- The dashboard password protects a single shared surface; accounts add roles, not tenancy.
- Back up `data/`: it holds the whole history.

## Code conventions

- One module per concern, no comments inside code files; explanations live in this guide, the README and `docs/RULES.md`.
- No unused code or dependencies.
- Anything an operator may change belongs in `.env`, and in `config.py` plus `.env.example` in the same change.
- All user-facing text is English, written in full sentences.

---

© 2026 Mohamed Abu Al-Saud Izzat. All rights reserved. · @A_Y_TR

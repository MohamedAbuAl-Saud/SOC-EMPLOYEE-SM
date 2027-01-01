# SOC-EMPLOYEE-SM

**A drop-in SOC analyst for one website: rule-based attack detection, incidents, Telegram alerts, AI explanations and a dashboard.**
Author: **Mohamed Abu Al-Saud Izzat** · Contact: [@A_Y_TR](https://t.me/A_Y_TR) · Version 1.1.2 · Proprietary, all rights reserved

![Dashboard](docs/screenshots/06-overview.png)

SOC-EMPLOYEE-SM sits in front of your site as a reverse proxy. It reads every request, matches it against rules you can read and edit, groups what it finds into incidents, explains them in English, and tells you on Telegram. Your application keeps running untouched: the same code, the same framework, no SDK and no changes to the site.

It is a monitor, not a firewall: it watches and reports by default, and only blocks when you ask it to.

---

## One page: what it is, what it does, what it costs

**Who it is for.** One person who runs one website and wants to know when someone is attacking it, without buying a SOC platform, hiring an analyst or reading raw logs at midnight. It runs on the smallest VPS you have.

**What it is.** One Python service. One container. One `.env`. A reverse proxy with a detection engine, an incident layer, a dashboard and an alert pipeline.

**What it detects**

| Area | Rules | Examples |
| --- | --- | --- |
| SQL injection | 9 | `UNION SELECT`, quoted boolean bypass, stacked statements, time-based functions, metadata probes |
| Cross-site scripting | 10 | `<script>`, inline event handlers, `javascript:` URIs, SVG payloads, escaped and double-encoded markup |
| Path traversal and file inclusion | 6 | `../../etc/passwd`, encoded traversal, PHP stream wrappers, absolute path reads |
| Command injection | 6 | `;cmd`, pipes, `$(...)`, backticks, reverse shells, destructive commands |
| Scanners and attack tools | 11 | sqlmap, nikto, nuclei, gobuster, wpscan, metasploit, commercial scanners |
| Probe paths | 19 | `.env`, `.git`, `wp-login.php`, phpMyAdmin, actuator, backups, credential files |
| Malformed and oversized requests | 8 | null bytes, control characters, broken percent encoding, header injection, oversized bodies |
| Behaviour | 4 | login brute force, request floods, 404 bursts, repeated identical errors |
| Availability | 5 | upstream 5xx, upstream timeout, upstream unreachable, site down, site recovered |
| Browser reports | 2 | front-end JavaScript errors and 5xx that a visitor's browser saw |

69 rules live in seven JSON files under `rules/`, each rule carrying an id, a name, a severity and a written description. The behaviour, availability and browser-report rules are built into the engine because they need state or a response, not a regular expression. Every rule has a true-positive test and every noisy one has a benign-traffic test next to it.

**What it will not catch.** Read this before you install it.

- Not a replacement for a WAF. Rules are signatures; a novel payload shape can pass. It reports rather than defends, so pair it with your framework's own input handling.
- No TLS termination. Put nginx, Caddy or Apache in front for HTTPS (see `DEPLOY.md`).
- No DDoS mitigation, no bot challenges, no CAPTCHA, no IP reputation feeds.
- No malware or file upload scanning.
- It watches HTTP requests and responses. It cannot see attacks inside an encrypted tunnel it is not part of, or attacks that never touch HTTP.
- Traffic to the dashboard is not run through the detection rules, and the console signs in with a password alone: no second factor, no email reset, no external identity provider.
- Single site per instance. One upstream per deployment; run several instances for several sites.
- State (counters, cooldowns, caches) lives in the process, so run exactly one worker process per instance (threads are fine). Scale by running more instances, not more workers.

**Resource footprint**, measured on a 2 vCPU container while proxying a local site:

| Measurement | Result |
| --- | --- |
| Added latency, median | **+1.6 ms** per request (1.30 ms direct → 2.87 ms through the monitor) |
| Added latency, p95 | +2.2 ms |
| Throughput, sequential, single process | 343 req/s proxied vs 801 req/s direct on loopback |
| Memory | ~65 MB RSS (master + one worker), flat under load |
| Disk | ~2 KB per stored event; 30-day retention by default |
| Dependencies | Flask, requests, gunicorn, google-genai (only for AI analysis) |

Reproduce it yourself with `python samples/benchmark.py`.

**Privacy.** Everything stays on your machine by default: the SQLite database, the dashboard, the logs. Three things can leave it, and you control each one:

- **Telegram alerts** (off by default): the alert text, including a truncated request snippet, goes to the bot chat you configure.
- **Gemini analysis** (off without a key): the request context of an event goes to Google's API.
- **Country lookup** (on by default, `GEOIP_ENABLED`): the attacker's IP is sent to `ip-api.com` once per new address, cached afterwards. Turn it off and incidents simply show the IP without a country.

There is no telemetry, no phone-home, no analytics.

---

## Screenshots

| | |
| --- | --- |
| ![Overview](docs/screenshots/06-overview.png) | ![Incident](docs/screenshots/03-incident.png) |
| Open incidents by severity, then the raw event log | One incident: timeline, plain-English explanation, AI analysis, handled/ignore |
| ![Incidents](docs/screenshots/04-incidents.png) | ![Event](docs/screenshots/05-event.png) |
| Incident list with state filters | One event: rule, client, matched target, escaped payload |
| ![Payloads](docs/screenshots/07-telegram-payload.png) | ![Admin](docs/screenshots/08-admin-status.png) |
| The exact Telegram alert and daily digest text this run produced | Admin console: uptime, dependencies, blocked addresses |
| ![ATT&CK](docs/screenshots/17-attack-view.png) | ![Settings](docs/screenshots/18-admin-settings.png) |
| ATT&CK view: incidents grouped by tactic and by technique | Console settings: every value, applied live and written to the audit log |
| ![Rule editor](docs/screenshots/19-rule-editor.png) | ![Terminal](docs/screenshots/20-terminal-console.png) |
| Rule editor: pattern, ATT&CK technique, and a test against a sample request before saving | Terminal interface: the same incidents and settings over SSH, no browser |
| ![First run](docs/screenshots/21-setup-questions.png) | ![Validation](docs/screenshots/22-setup-validation.png) |
| The first run: four typed answers, the rest Enter | A wrong answer is explained and asked again, nothing is written |
| ![Admin settings](docs/screenshots/23-admin-settings.png) | ![Terminal settings](docs/screenshots/25-terminal-settings.gif) |
| Admin settings: the connection values written to .env, secrets masked, every value editable | The settings command changing a value and reading it back |

The Telegram image is the exact payload text the notifier sends, captured from a live run with a real Gemini analysis; the emoji that lead each block are stripped in that render because the build machine has no emoji font. A live delivery needs a working bot token in `.env` (the development token was revoked, so the delivered screenshot is not in this folder).

---

## Install in one command

On a fresh Ubuntu 22.04 or 24.04 server, as root, from inside the unpacked folder:

```bash
sudo bash install.sh
```

It asks six things, each explained in the prompt, then does the rest itself: generates the secrets, writes `.env` with mode 600, installs the systemd service, builds the image, starts the monitor, waits for the health endpoint and prints the console URL and the password.

```
Step 1 of 6  Your site
    The monitor sits in front of this site and forwards every request to it.
    Site to protect: https://your-site.com

Step 2 of 6  Telegram alerts (optional)
    Alerts go to a bot you own. To create one:
      1. In Telegram, open @BotFather and send /newbot
      2. Give it a name and a username; it replies with a token like 123456:AAH...
      3. Paste that token here. Press Enter to skip alerts for now.
    Bot token (Enter to skip):

Step 3 of 6  Where the alerts are delivered
    Send any message to your new bot in Telegram first, then continue.
    Found chat id 123456789
    Use this chat id? [Y]:

Step 4 of 6  Console path
    This is the private address of the admin console, for example
      https://soc.your-site.com/my-console
    Pick something only you know. Type it without the leading slash.
    Console path [_monitor]: my-console

Step 5 of 6  Console password
    This is the password for the owner account, at least 8 characters.
    Typing is hidden. Press Enter to accept a generated password.
    Password (Enter for a generated one):

Step 6 of 6  The Gemini key (optional)
    What it is: a free API key from Google that lets the tool read an incident
    and explain it. Where to get it, one line at a time:
      1. Open https://aistudio.google.com/apikey in a browser
      2. Sign in with a Google account
      3. Press Create API key
      4. Choose or create a project when it asks
      5. Copy the key it shows (it starts with AIza)
      6. Paste it here and press Enter
    It is checked with a real call before the install continues, never printed
    back, and stored only in .env. Press Enter to skip and add it later in the
    console under Settings.

Step 5b  Admin password
    The admin section of the console asks for this before it opens, on top of
    the console sign-in. At least 12 characters, typing is hidden, and it is
    stored in .env as ADMIN_PASSWORD. Press Enter to accept a generated one.

Step 6 of 6  SOC analyst team
    The analyst team reviews every escalated incident: triage, investigation,
    source intel and reporting. It needs a Gemini API key. Without one the
    console, the alerts and the PDF reports still work.
    Enable the SOC analyst team? [Y]:
```

Every optional question takes Enter for a safe default. Re-running the installer keeps an existing `.env`. The installer prints the console password and the admin password once at the end; both are in `.env` with mode 600.

```bash
sudo bash install.sh --upstream https://site.example.com --yes     unattended, every default
sudo bash install.sh --dry-run                                     check the host, change nothing
sudo bash install.sh --path my-console --analyst no                answer from the command line
```

The installer writes `soc-employee-sm.service` and enables it: the monitor starts on boot and restarts itself if it stops. Its log is `journalctl -u soc-employee-sm`. `screen` works as a manual alternative when you want to watch the log in a terminal.

## First run: the setup questions

Without the installer, start it with `python3 run.py`. With no `.env` yet, it asks. The site, the bot token, the chat id, the Gemini key, the console path and the console password are typed; the admin password can be Enter for a generated one; the rest is Enter:

```
SOC-EMPLOYEE-SM first run
Enter keeps the value in brackets. What you type for a token, a key or a password is not printed.

  Site to protect, the address the monitor forwards to [http://127.0.0.1:9000]: https://your-site.com
  Use the default port 8080? [Y/n]: Y
  Telegram bot token from @BotFather: 123456:AAH...
  Telegram chat id for the alerts: 123456789
  Gemini API key from aistudio.google.com/apikey: AIza...
  Console path, the address you open the dashboard at: /my-console
  Console sign-in password:
  Admin password for the admin section, Enter generates one:
  Most alerts sent in any one hour [20]:
  Seconds one rule stays quiet after it alerts [60]:
  Addresses to leave alone, comma separated, Enter for none []:
  Days of events to keep, 0 keeps everything [30]:
  Timezone [Africa/Cairo]:
```

Every answer is checked before anything is written. The site address must be a full `http://` or `https://` URL, the port must be 1 to 65535, the bot token must look like a token from @BotFather, the chat id must be a number or `@channel`, the Gemini key must start with `AIza`, the console path cannot be a reserved word such as `/admin`, and the admin password must be at least 12 characters. A wrong answer is explained and asked again; nothing is written until all of them pass. Tokens, keys and passwords are read without echo, so nothing typed at those questions is shown on screen or printed back. Press Enter at the admin password question and one is generated for you: 24 characters, shown once at the end of the setup and stored in `.env` as `ADMIN_PASSWORD`.

The port is the only yes/no question. Answer `n` and it asks which port to use, and the monitor and the site are both served on that port.

The file is written with mode 600. Only the two internal keys (`SECRET_KEY` for session signing, `SITE_KEY` for the browser report endpoint) are generated on their own; the admin password is generated only when you leave that question empty, and it is printed once so you have it. Every other value you were asked for is the one you typed.

The setup runs again whenever `.env` has no `UPSTREAM_URL` or no `LISTEN_PORT`, and on demand with `soc-employee-sm setup`. Existing answers become the defaults, so Enter keeps them.

## Changing a setting: three ways

| Where | How | When it applies |
| --- | --- | --- |
| The file | edit `.env` and restart the monitor | at start |
| The terminal | `soc-employee-sm settings` prints every value, `soc-employee-sm settings UPSTREAM_URL=https://site.example` changes one, `soc-employee-sm setup` asks every question again | at the next start |
| The browser | the admin page, `<console>/admin/settings` | immediately, and written to `.env` |

The connection values are one value in three places. The admin page writes `.env` when it saves, so the file always shows what the tool is using; the terminal command writes the same file. Nothing needs a code change, and nothing is stored in two places that can disagree.

**Which values need a restart:** `LISTEN_HOST`, `LISTEN_PORT`, `DASHBOARD_PATH`, `DATABASE_PATH`, `RULES_DIR`, `SECRET_KEY`, `TIMEZONE`. Everything else applies on the next request or the next alert. The admin page shows a red line naming what is waiting for a restart, and `soc-employee-sm settings` says the same.

### The admin section has its own password

Signing in to the console is not enough to change settings. `/admin` asks for `ADMIN_PASSWORD` from `.env` before it opens, five wrong entries end the session, and every attempt lands in the audit log. The setup generates that password for you unless you type one, so a new installation is never left with the admin section open. It can be changed from the admin page, from `soc-employee-sm settings ADMIN_PASSWORD=...`, or in the file.

Secrets are masked wherever they are shown, in the terminal and in the browser: the bot token, the Gemini key and the admin password show their first four characters and stars for the rest.

### The settings command

```
$ soc-employee-sm settings
SOC-EMPLOYEE-SM settings, read from /opt/soc-employee-sm/.env and the database

Connection and access
  upstream_url                   https://your-site.com  .env
  port                           8080  .env
  dashboard_path                 /my-console  .env
  admin_password                 1234************  .env
  telegram_enabled               on
  telegram_bot_token             1234********************  .env
  telegram_chat_id               123456789  .env
  gemini_api_key                 AIza******************  .env
...
Change one with: soc-employee-sm settings UPSTREAM_URL=https://example.com
Answer everything again with: soc-employee-sm setup
```

The same list, with the same masks, is on the admin page. One value at a time:

```
$ soc-employee-sm settings ALERT_MAX_PER_HOUR=40
  ALERT_MAX_PER_HOUR       40

Saved to /opt/soc-employee-sm/.env. The monitor reads the file when it starts, so restart it to load this.
```

## Requirements

| | Minimum | Recommended |
| --- | --- | --- |
| OS | Debian 11, Ubuntu 20.04, RHEL 8, Alma 8, Rocky 8, Fedora 38 | Debian 12, Ubuntu 22.04 or 24.04, RHEL 9, Alma 9, Rocky 9 |
| Architecture | x86_64 or arm64 | x86_64 |
| Memory | 512 MB | 1 GB |
| Disk | 1 GB free | 2 GB free |
| Python | 3.10 | 3.12 |
| Ports | 8080 for the monitor, 80 and 443 for the proxy in front of it | the same, with a domain and TLS |

Root is needed for the installer and for raw packet capture, and for nothing else. The installer detects apt, dnf, yum or zypper, checks the memory, disk and Python version, and says plainly what is missing instead of failing later. The full list, including every optional source and what happens without it, is in [`docs/requirements.md`](docs/requirements.md) and is shown in the console under Admin, System status.

The protected site can live anywhere, including a static host such as Vercel or Netlify; the monitor only needs its public URL.

## Compatibility

- **Linux distributions:** Debian and Ubuntu, the RHEL family (RHEL, Alma, Rocky, Fedora) and SUSE, installed by apt, dnf, yum or zypper.
- **Web servers and log formats:** nginx, Apache and any combined-format access log, plus Caddy's JSON log. The console lets you pick the format, and a line in a format the monitor does not know is skipped, never fatal.
- **Deployment:** systemd on the host, or Docker and Docker Compose. Both images build for x86_64 and arm64.
- **Python:** 3.10 and newer; the code is tested on 3.10.
- **Browsers:** any current desktop or mobile browser. The console is plain HTML and CSS, with one small script on the rule editor page.

Anything outside that list is not supported, and the tool says so rather than misbehaving quietly.

**Without Docker (development)**

```bash
pip install -r requirements.txt
cp .env.example .env && $EDITOR .env
python run.py
```

## Running it day to day

| Task | Command |
| --- | --- |
| Open the console | `http://<server>:$PORT/<DASHBOARD_PATH>` and type the password the installer printed; there is no username field |
| What is installed | `soc-employee-sm status` |
| Change the console password | `soc-employee-sm password` (asks twice, applies at once, no restart) |
| Move the console | `soc-employee-sm path my-console` |
| Lift a block | `soc-employee-sm unblock 1.2.3.4` |
| Follow the logs | `soc-employee-sm logs`, or `journalctl -u soc-employee-sm -f` |
| Stop / start / restart | `soc-employee-sm stop`, `soc-employee-sm start`, `soc-employee-sm restart` |
| Is the service healthy | `systemctl status soc-employee-sm` |
| Update | unpack the new release over the folder, keep `.env` and `data/`, then `systemctl restart soc-employee-sm` |
| Back up | `sqlite3 data/events.db ".backup /root/soc-employee-sm-$(date +%F).db"` |
| See every setting | `soc-employee-sm settings` (masked) or the admin page, which shows the same list |
| Change one setting | `soc-employee-sm settings KEY=VALUE`, the admin page, or `.env`; the first two write `.env` for you |
| Answer the setup again | `soc-employee-sm setup` |

**Troubleshooting**

| Symptom | Check |
| --- | --- |
| `docker: command not found` | re-run `install.sh`, it installs Docker |
| The console does not load | `curl -s http://127.0.0.1:8080/_monitor/health` on the server |
| Health says `down` | `UPSTREAM_URL` must be the full public URL of the site, no trailing slash |
| No Telegram alerts | token and chat id in `.env`, `TELEGRAM_ENABLED=true`, and you must have messaged the bot once |
| Every client shows `127.0.0.1` | the reverse proxy in front must send `X-Forwarded-For`, and `TRUST_PROXY_HEADERS=true` |
| Dashboard keeps asking for the password | `SECRET_KEY` changed between restarts |

**Plain Python (one minute)**

```bash
python3 -m venv .venv && . .venv/bin/activate
pip install -r requirements.txt
python run.py
```

`run.py` asks the setup questions itself when there is no `.env`, so `cp .env.example .env` is only needed if you would rather start from the file. Both routes write `.env` with mode 600.

Both start in `MODE=alert`: nothing is blocked, everything is recorded. Point your site's traffic at the monitor, or put the monitor in front of your site, and watch the dashboard fill.

Per-setup pages, each ending with how long it takes: [`docs/integrations/`](docs/integrations/README.md) — Docker Compose, nginx, Apache, Node/Next.js, Flask/Django, PHP.

---

## How it works

```
client ──► nginx (TLS) ──► attack monitor :8080 ──► your app (UPSTREAM_URL)
                                   │
                    ┌──────────────┼───────────────┬──────────────┐
                    ▼              ▼               ▼              ▼
                rules engine   incidents      SQLite store    notifier
                (69 rules)     (grouping)     (events, geo)   ├─ Telegram
                    │              │                          └─ Gemini
                    └──────────────┴──► dashboard (/_monitor, password)
```

1. **Inspect.** Every request is normalised: path, query, body, cookies, user agent and headers, each decoded up to three times (percent, HTML entities) so encoded payloads are seen in the clear.
2. **Match.** Pattern rules run over those variants; structural checks run first (null bytes, control characters, broken encoding, header injection, oversized bodies). Behaviour rules count requests per IP in sliding windows.
3. **Record.** Each hit becomes an event: timestamp, client IP, method, path, rule, severity, the matched target, a truncated and control-character-escaped payload snippet, user agent, action and status.
4. **Group.** Events with the same rule and client inside `INCIDENT_WINDOW_MINUTES` join one incident, which keeps the highest severity, counts the events and keeps its own timeline. Upstream errors group by path instead.
5. **Explain.** If a Gemini key is set, the event context and the client's recent history go to the model, which answers in three sentences: what was attempted, how serious it is, what to do next. The answer is cached per payload, capped per hour, timed out, escaped before display and never allowed to change the verdict or the routing.
6. **Alert.** Important events go to Telegram, labelled `ATTACK EVENT` or `ERROR EVENT`, with a per-incident cooldown and a grouped count of suppressed repeats. If Telegram or Gemini is off, the alert text says so and nothing is sent.
7. **Report.** A daily digest at `DIGEST_TIME` counts events, lists the most important incidents, names what is still open and says whether the site went down.

### Incidents, not a stream

The dashboard leads with open incidents by severity. Each incident has:

- a severity (the highest of its events) and a kind (attack or error)
- the client IP with its country when resolvable, and the path
- what was attempted and what to do, in plain English, from the rule's category
- the AI analysis when one exists
- a timeline of the events that built it
- a state you set: **open**, **handled** or **ignored** — handled incidents do not absorb new events, so a returning attacker opens a fresh one

### Error and downtime coverage

The monitor watches the site's health as well as its attackers:

- upstream 5xx responses are recorded as error events, grouped per path
- upstream timeouts and refused connections produce a clean error page (504/502) instead of a hang, plus a critical alert
- a background health check (`HEALTH_CHECK_PATH`, every `HEALTH_CHECK_INTERVAL_SECONDS`) alerts when the site goes down after `HEALTH_FAILURE_THRESHOLD` failures and again when it recovers
- the JavaScript snippet in `client/soc-watch.js` reports front-end errors and failed 5xx fetches to `/_monitor/report` with your `SITE_KEY`

---

## Rules: read them, edit them, add your own

A rule file is JSON, documented by the fields themselves:

```json
{
  "category": "sqli",
  "title": "SQL injection",
  "description": "Patterns that only appear when an attacker tries to change the SQL statement behind a parameter.",
  "targets": ["path", "query", "body", "cookie"],
  "decode": true,
  "rules": [
    {
      "id": "sqli-union-select",
      "name": "UNION SELECT in a parameter",
      "severity": "high",
      "description": "Classic union-based injection that appends a second result set to the original query.",
      "pattern": "(?i)\\bunion\\b[\\s/*+(]{0,10}\\b(?:all[\\s/*+(]{0,10})?\\bselect\\b"
    }
  ]
}
```

- `targets`: any of `path`, `query`, `body`, `cookie`, `user_agent`, `header`
- `decode`: match against decoded variants as well as the raw value
- `structural`: instead of a pattern, name one of the built-in structural checks (`null_byte`, `control_characters`, `invalid_percent_encoding`, `too_many_parameters`, `overlong_query`, `header_injection`, `oversized_body`, `double_encoded_payload`)
- `severity`: `low`, `medium`, `high`, `critical` — drives alerting and blocking

Rules reload when the service restarts. `docs/RULES.md` lists every rule, what it catches and what it deliberately ignores.

### False positives are part of the design

Benign traffic that must never alert has a test of its own: `q=O'Brien and sons`, `q=union station news`, `q=how to use the script tag`, `q=a guide to bash scripting`, `id=42&page=2`, `file=report.final.pdf`, `/blog/how-to-be-a-good-administrator`, a real Chrome user agent. If you add a rule, add its benign neighbour in the same test file. Run `bash samples/benign.sh` against a live instance and the dashboard must stay empty.

---

## The team: four analysts, one case file

An incident is worked in four stages, and each stage writes its finding, verdict and score onto the incident, so the page reads like a case file rather than a log dump:

| Stage | What it concludes |
| --- | --- |
| **Triage** | attack class, a score out of 100, a verdict (confirmed, suspicious, noise) and whether the incident clears the escalation bar, with the reason |
| **Investigation** | what the attacker was trying to achieve, which class of attack, what a successful attempt would have gained, which evidence supports that reading, and the next step |
| **Intel** | the source IP, its country, its other incidents in the week and what it did most recently |
| **Reporting** | the assembled case: facts, suggested action, state |

Triage, intel and reporting are rule-driven and always available. Investigation adds the model reading when a key is set, and degrades to the rule-based text when it is not.

## Escalation: not everything becomes an alert or a report

Benign and near-miss traffic produces nothing user-visible; it is counted and dropped. A single low-confidence event stays in the event log and is auto-closed after `AUTO_CLOSE_MINUTES` without an alert or a report.

An incident is escalated, and only then alerted and exported, when it clears a real bar: a critical severity, a clear attack class at high severity, corroboration (the same source repeating), a blocked request, or repeated medium-severity events. The incident page states the reason in one line, and the PDF export refuses incidents that did not clear it.

Measured on the shipped samples: the benign script sends 10 requests that look like attacks to a naive filter (apostrophes, the words union and script, dotted filenames, a semicolon list, an admin word in a URL) and produced **0 events and 0 incidents**. The hostile samples produced 78 events, 28 incidents, of which **22 escalated**.

## Server log monitoring

The monitor also reads the server's own logs, so an attack that never reached the proxy still becomes an incident.

- **nginx access log**: every line is run through the same detection rules as live traffic; 5xx responses become error events.
- **nginx error log**: `[error]` and `[crit]` lines become error events, with the client address when the line carries one.
- **auth log**: failed passwords and invalid users become one grouped incident per source address, which is the SSH brute-force signal.
- File offsets are stored in the database, so a restart never re-reads the same lines.
- Off by default: set `LOG_WATCH_ENABLED=true` and list the files in `LOG_SOURCES`. In Docker, mount the host log directory read-only (the deploy compose file does it).

## Terminal interface

The same data and the same controls, without a browser:

```bash
soc-employee-sm console          # the interactive view
soc-employee-sm console --once   # a snapshot printed to stdout, for logs and scripts
```

Four views on one screen, switched with Tab or the number keys: incidents (with severity, source, technique and the action keys `h` handled, `i` ignore, `o` reopen), the event stream of the last 24 hours, the state of every source and the last event, and the settings list, where Enter edits a value. A help line always shows the keys, and the whole thing is keyboard only, so it works over SSH on a small terminal.

It reads and writes the same SQLite database and the same settings as the web console, so a change made in one appears in the other, and every change is written to the audit log the same way. A connection value changed in the terminal view is written to `.env`, exactly as the admin page does it. It uses only the standard library. If it is not attached to a terminal, or the terminal is too small, it prints a snapshot instead of failing.

Two commands do the settings without the full view:

```bash
soc-employee-sm settings                          # every current value, secrets masked
soc-employee-sm settings ALERT_MAX_PER_HOUR=40    # change one, saved to .env
soc-employee-sm setup                             # ask every setup question again
```

## Host and Windows logs

The monitor reads more than web logs. Each source has its own switch in the console (Settings, Log sources), and the status page shows which ones are live, which files are missing and why a source is off.

| Source | What is read | What it produces |
| --- | --- | --- |
| nginx access and error logs | every line through the detection rules, plus 5xx and `[error]` lines | attack and error events |
| Linux auth and syslog | failed logins, successful logins, sudo commands, service start/stop/enable | brute-force, valid-account and persistence events |
| Windows Event Log | an export of the security log as JSON lines: 4624, 4625, 4720, 4726, 4732, 7045 | logon, account and service-install events |

Every one of them goes through the same pipeline, so a host or Windows event becomes an incident with a severity, an ATT&CK technique, an alert and a place in the case file, exactly like a web attack. The Windows setup is in [`docs/windows-events.md`](docs/windows-events.md); a missing file is a clean disabled state, never an error.

## Raw packet capture

Off by default. When it is on, the monitor reads frames straight from the interface, reassembles HTTP requests out of TCP payloads, runs the same rules over them and keeps the first bytes of the packet as evidence, which the incident page shows under Capture evidence.

```ini
PACKET_CAPTURE_ENABLED=true
PACKET_INTERFACE=eth0          # empty lets the kernel pick
PACKET_FILTER=tcp port 80 or tcp port 443
PACKET_MAX_PER_SECOND=200
```

It needs root or the `CAP_NET_RAW` capability, and it only runs on Linux. If either is missing the console says exactly why ("packet capture needs root or the CAP_NET_RAW capability") and everything else keeps working. In Docker, add `cap_add: [NET_RAW]` and `network_mode: host` to the service if you want capture inside the container; the deploy compose file is written for the host-network case.

## Rule editor

Admin, Rules, New rule. Write a rule without touching a file: the id, the name, the category, the severity, the ATT&CK technique, where to look (path, query, body, cookie, user agent, headers), the regular expression or a structural check, and a sentence that explains what it means.

- It validates before saving: the id must be unique, the pattern must compile, the technique must exist in the map.
- Test it against a sample request first; the page shows the field it matched and the exact fragment.
- Saving writes `rules/custom-<id>.json` in the same format as the shipped rules, reloads the engine and takes effect on the next request. Every save, edit and delete is written to the audit log.
- Shipped rules can be disabled, never overwritten or deleted; your own rules can be deleted.

## MITRE ATT&CK

Every rule carries a technique, and so does every incident that comes from a log source. The incident page names the technique, its tactic and its id; the PDF case file prints it on the cover and in the indicators; and the ATT&CK view groups the last week of incidents by tactic and by technique so you can see which stage of an attack the site is being pushed towards.

## Console protection

The console defends itself, and the policy is visible on the system status page.

| Event | Result |
| --- | --- |
| 5 wrong passwords from one address | that address cannot sign in to the console for 1 hour, even with the right password |
| 3 sign-in attempts while locked out | the address is blocked for 48 hours |
| A request against the console that matches a rule at high or critical severity | the address is blocked for 48 hours |
| The admin section without `ADMIN_PASSWORD` | the section stays closed; a wrong password five times ends the session |

A block also applies to the protected site, shows up under Address blocking, and can be lifted there or with `soc-employee-sm unblock`. Every lock and every block is recorded as an incident, alerts on Telegram and is written to the audit log. The thresholds are settings: `CONSOLE_LOCK_ATTEMPTS`, `CONSOLE_LOCK_MINUTES`, `CONSOLE_SUSPICIOUS_ATTEMPTS`, `CONSOLE_BLOCK_HOURS`.

## Alert switches

Admin → Alert switches turns each alert type on or off without editing a file: one switch per detection category (injection, cross-site scripting, traversal, command injection, scanners, path probing, malformed requests, behaviour, site errors, upstream) and one per severity.

The switches gate the console inbox and the Telegram bot together. A muted type is still detected, still stored, and still counted in the daily digest; it stops raising an alert. The inbox shows how many incidents the current switches hide, with one click to see everything.

## Retention

`LOG_RETENTION_DAYS` keeps evidence for a fixed window and is 30 days by default; set it to `0` and nothing is pruned. The cleanup runs in the background every six hours and only touches closed cases: events older than the window that belong to a closed incident are removed with that incident. **An open incident is never deleted, however old it is.** The daily digest, the counters and the audit log are untouched.

Everything else stays until someone deletes it on purpose. The owner's Delete button on an incident or an event asks you to type DELETE, removes that one record (and its events, for an incident), and writes the deletion to the audit log with your name. Analysts cannot delete anything, and the audit log itself is append-only.

Log watching stores its file offsets, so a restart never re-reads or drops a line. Nothing in the product truncates a log file.

## Admin console

Owner accounts see the console; analyst accounts are read-only and are refused server-side, not just in the template.

- **Accounts**: create owner or analyst accounts, reset passwords, disable an account. Passwords are scrypt hashes with per-account salts.
- **Rules**: all 69 rules with description, severity, 30-day hit count and a switch. A switch applies immediately, without a restart, and is written to the audit log.
- **Settings**: the connection values (site, port, console path, admin password, Telegram, Gemini key), the alert ceiling and cooldown, exempt addresses, retention, timezone, then mode, severity floors, behaviour thresholds, log sources, digest and AI. Connection values are written to `.env`; the rest are overrides applied live. Every secret is masked.
- **The admin section itself** asks for `ADMIN_PASSWORD` before any of this opens.
- **Blocked addresses**: the current blocks with expiry and reason, an immediate unblock, and a manual block form.
- **Audit log**: append-only, every login attempt and every admin action with actor, target, detail, IP and time.
- **System status**: uptime, requests seen, events by severity, upstream health, Telegram counters, Gemini state and the AI call budget.

## IP blocking

Off by default. When `IP_BLOCKING_ENABLED=true`, an address is blocked for `IP_BLOCK_MINUTES` after `IP_BLOCK_THRESHOLD` escalated incidents inside `IP_BLOCK_WINDOW_HOURS`, and every visitor from it gets the block page. Private, loopback, reserved and multicast ranges are never blocked; low-confidence incidents never trigger a block; the alert is sent whether blocking is on or off. Blocks expire on their own and each block and unblock is audited.

## PDF reports

Every escalated incident exports as a PDF case file: a cover block with the incident id, severity, state and the author credit, then numbered sections for summary, what was attempted, evidence, analyst findings by stage, indicators of compromise, recommended actions and the timeline, with a running header, page numbers on every page and the copyright footer. It is built with reportlab, which is optional: the core service runs without it and the export endpoint says so. The bundled DejaVu Sans covers Latin and Arabic, so a name or a term in another script still renders.

## Settings

All editable values live in one `.env`; `.env.example` is the complete, commented list. The ones that matter first:

| Setting | Default | Meaning |
| --- | --- | --- |
| `UPSTREAM_URL` | `http://127.0.0.1:9000` | the site behind the monitor |
| `MODE` | `alert` | `alert` records only, `block` also stops matching requests |
| `BLOCK_MIN_SEVERITY` | `high` | what `block` mode stops |
| `LISTEN_PORT` | `8080` | the port the monitor listens on, and the site is served on it |
| `DASHBOARD_PATH` | `/_monitor` | the private console address; the setup asks for your own |
| `DASHBOARD_PASSWORD`, `ADMIN_PASSWORD` | set at setup, the admin one generated if you press Enter | console sign-in, then the admin section password |
| `SECRET_KEY`, `SITE_KEY` | generated | session signing, browser report endpoint |
| `TELEGRAM_ENABLED`, `TELEGRAM_BOT_TOKEN`, `TELEGRAM_CHAT_ID` | set at setup | alert delivery |
| `GEMINI_API_KEY`, `GEMINI_MODEL` | set at setup, `gemini-3.5-flash-lite` | the AI explanation on every alert and incident |
| `ALERT_MAX_PER_HOUR` | `20` | the most messages the bot sends in an hour; the rest are counted, not sent |
| `RULE_COOLDOWN_SECONDS` | `60` | how long one rule stays quiet after it alerts |
| `EXEMPT_IPS` | empty | addresses or ranges forwarded untouched: no rules, no alerts, no blocks |
| `LOG_RETENTION_DAYS` | `30` | days of closed cases kept; `0` keeps everything |
| `TIMEZONE` | the server timezone | the clock of the digest and the console |
| `DIGEST_TIME` | `08:00` | when the daily digest is sent |
| `LOG_WATCH_ENABLED`, `LOG_SOURCES` | off | server log monitoring (nginx access and error, auth) |
| `INCIDENT_WINDOW_MINUTES` | `30` | how long one incident keeps absorbing events |
| `BRUTE_FORCE_THRESHOLD`, `FLOOD_THRESHOLD`, `NOTFOUND_THRESHOLD` | 8, 120, 25 | behaviour rule limits |

`SETTINGS_VERSION=1` is the version of this settings surface; `UPGRADING.md` says what changes between versions.

The first eleven of these are what the setup asks for, and they are the ones the admin page writes back to `.env`. The alert ceiling is what stops a flood from getting your bot throttled: once `ALERT_MAX_PER_HOUR` messages have gone out in the last hour, the monitor keeps counting and stops sending, and the console shows the suppressed count. `EXEMPT_IPS` takes single addresses and ranges (`203.0.113.4,10.0.0.0/8`); a request from one of them is forwarded without a rule seeing it, so your own checks never fill the console with incidents or block you.

---

## Security of the engine

The monitor sits in front of your site, so the engine itself has to survive hostile input. Four things are done about it, and [`docs/security.md`](docs/security.md) says how each one was tested and what is still a limit.

- **Regular expressions.** A bracket-aware scanner refuses backreferences, nested unbounded quantifiers and oversized patterns, both when rules load and when one is saved from the editor. Every value is capped at 8192 characters before a pattern sees it. Measured worst case: 9.6 ms for one request through all 69 rules, on deliberately hostile 8 KB input.
- **Request guards.** A header block over 64 headers, 8192 bytes, or one value over 8192 characters is refused with 431. `Content-Length` together with `Transfer-Encoding` is refused with 400, because that is how request smuggling is built.
- **The console.** A CSRF token on every change, `HttpOnly` and `SameSite=Lax` session cookies, scrypt password hashes, a lockout after five wrong passwords, and a 48-hour block when a console request matches a rule. `X-Forwarded-For` is honoured only from a proxy on loopback or a private network, so a visitor cannot choose the address an incident is recorded against.
- **Honest limits.** The regex check catches the shapes that cause catastrophic backtracking in practice, not every slow pattern; slow clients need a front proxy with header and body timeouts; and nothing here has been through an external penetration test.

---

## Tests

```bash
pip install pytest && python -m pytest
```

439 tests, grouped by what they protect:

| Group | Tests |
| --- | --- |
| SQL injection rules (true positives and benign look-alikes) | 14 |
| Cross-site scripting rules, encoded and double-encoded | 15 |
| Path traversal and file inclusion | 10 |
| Command injection | 11 |
| Scanners and probe paths | 11 + 23 |
| Malformed and oversized requests | 9 |
| Behaviour rules: brute force, floods, 404 bursts, windows | 8 |
| Proxy pass-through: methods, bodies, cookies, gzip, headers, block mode | 13 |
| Upstream failures: 5xx, timeout, refused connection, clean error page, error grouping | included in the proxy group |
| Notifier: formatting, cooldown, suppressed counts, transport failure | 8 |
| Gemini analysis: cache, hourly cap, quota, timeout, secret redaction, missing key | 9 |
| Incidents: grouping, window expiry, escalation, states, timeline | 12 |
| Daily digest: counts, downtime, once per day | 7 |
| Health check: threshold, down, recovery | 5 |
| Browser report endpoint: site key, rate limit, 5xx | 5 |
| Storage, geo cache, settings validation, compatibility, dashboard auth | 46 |
| Console guard: lockout, 48-hour block, unblock, audit | 16 |
| Alert switches: per category, per severity, inbox and Telegram together | 11 |
| Maintenance command: password, console path, status, unblock | 23 |
| Admin console: deletion, address blocking, audit | 21 |
| Incident detail: raw request, evidence, related activity, action | 6 |
| ATT&CK mapping: every rule, the summary view, the PDF | 8 |
| Rule editor: validation, save, preview, delete, audit | 16 |
| Packet capture: frame decoding, HTTP parsing, evidence, clean off state | 9 |
| Host and Windows log sources: parsers and pipeline | 13 |
| Console settings: every field, validation, audit | 6 |
| Password sign-in: hashing, roles, refusal of analysts | 9 |
| PDF case file: sections, escaping, credit on every page | 6 |
| Server log monitoring: nginx, Apache, Caddy JSON, auth | 9 |
| Security of the engine: regex safety, request guards, CSRF, address trust, cookie | 27 |
| Demo and example hygiene: no real website as an upstream | 3 |
| Terminal interface: views, rendering, snapshot mode | 8 |
| First-run setup: every value checked, secrets typed without echo, .env written, the admin password generated on Enter | 18 |
| Admin password gate, masked secrets, .env writes from the page, exempt addresses, alert ceiling, retention | 24 |

---

## Layout

```
soc-employee-sm/
├── soc_employee_sm/            the service, one file per module (incl. console_guard, alertpolicy, manage)
│   ├── app.py            application factory, request pipeline, proxy routes
│   ├── proxy.py          reverse proxy pass-through and upstream failures
│   ├── detector.py       rule matching over normalised request parts
│   ├── rules.py          rule file loading and validation
│   ├── checks.py         structural checks (encoding, size, injection)
│   ├── payload.py        request parts, decoding variants, snippet escaping
│   ├── state.py          sliding windows: brute force, floods, 404 bursts
│   ├── events.py         event records
│   ├── storage.py        SQLite: events, incidents, geo cache, digest queries
│   ├── pipeline.py       record: store, group into an incident, alert
│   ├── notifier.py       Telegram transport, formatting, cooldown, grouping
│   ├── analysis.py       Gemini analysis with cache, cap and timeout
│   ├── digest.py         daily summary and its scheduler
│   ├── health.py         site health checks and down/recovery alerts
│   ├── geoip.py          country lookup with cache, in the background
│   ├── dashboard.py      login, overview, incidents, events, report endpoint
│   ├── texts.py          the wording for every category and rule
│   ├── config.py         .env loading and validation
│   ├── setup.py          first-run questions, value checks, .env writing, admin password gate
│   ├── runtime.py        background workers and shutdown
│   └── preview.py        print the exact Telegram text for a stored event
├── rules/                seven documented rule files
├── client/soc-watch.js   browser error reporter for app-level errors
├── tests/                439 tests
├── install.sh            the guided installer
├── soc-employee-sm        the maintenance command
├── samples/              demo site, attack and benign traffic, benchmark
├── docs/                 rule reference, integration guides, screenshots
├── Dockerfile, docker-compose.yml, requirements.txt, pyproject.toml
├── .env.example, DEPLOY.md, DEVELOPER.md, UPGRADING.md, CHANGELOG.md
```

## Upgrade path

`CHANGELOG.md` records every version; `UPGRADING.md` explains the procedure (pull, back up `data/`, restart) and what changes when `SETTINGS_VERSION` moves. Database migrations run automatically at start-up.

## Licence

Proprietary. Copyright © 2026 Mohamed Abu Al-Saud Izzat. All rights reserved. See `LICENSE`; third-party components keep their own licences.

© 2026 Mohamed Abu Al-Saud Izzat. All rights reserved. @A_Y_TR

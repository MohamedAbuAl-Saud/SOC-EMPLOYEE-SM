# Sample traffic

Every sample runs against a throwaway site so nothing here needs a real domain.

Start the demo site and the monitor:

```bash
python samples/demo_site.py
MODE=alert UPSTREAM_URL=http://127.0.0.1:9000 DASHBOARD_PASSWORD=dev-password TELEGRAM_ENABLED=false python run.py
```

Then pick one:

```bash
python samples/generate_traffic.py --monitor http://127.0.0.1:8080
bash samples/attacks.sh http://127.0.0.1:8080
bash samples/benign.sh http://127.0.0.1:8080
python samples/benchmark.py
```

## What each sample triggers

| Sample | Request | Rule that fires |
| --- | --- | --- |
| `attacks.sh` | `/search?q=1 UNION SELECT ...` | `sqli-union-select` |
| `attacks.sh` | `/login?user=admin' OR '1'='1` | `sqli-boolean-quote` |
| `attacks.sh` | `/item?id=1;DROP TABLE users` | `sqli-stacked-statement` |
| `attacks.sh` | `/comment?text=<script>alert(1)</script>` | `xss-script-tag`, `xss-alert-call` |
| `attacks.sh` | `/comment?text=<img src=x onerror=alert(1)>` | `xss-event-handler` |
| `attacks.sh` | double encoded `<script>` | `malformed-double-encoded`, `xss-script-tag` |
| `attacks.sh` | `/files?file=../../../../etc/passwd` | `traversal-dot-dot`, `traversal-unix-target` |
| `attacks.sh` | `php://filter/...` | `traversal-stream-wrapper` |
| `attacks.sh` | `/ping?host=127.0.0.1;cat /etc/passwd` | `cmd-separator-command` |
| `attacks.sh` | `$(id)` | `cmd-subshell` |
| `attacks.sh` | sqlmap user agent | `scanner-sqlmap` |
| `attacks.sh` | `/.env`, `/.git/config`, `/wp-login.php`, `/phpmyadmin`, `/backup-2026.zip` | `probe-env-file`, `probe-git-directory`, `probe-wordpress-login`, `probe-database-panel`, `probe-backup-file` |
| `attacks.sh` | null byte, header injection | `malformed-null-byte`, `malformed-header-injection` |
| `generate_traffic.py` | ten failed logins from one IP | `brute-force-login` |
| `generate_traffic.py` | thirty 404s from one IP | `notfound-burst` |
| `generate_traffic.py` | `/boom` | `upstream-5xx` (error event) |
| `benign.sh` | apostrophes, the words union and script, dots in filenames | nothing |

The benign script is the false positive test: it must leave the dashboard empty.

# Deploying on a Linux VPS, with HTTPS, in front of a real site

This is the production path: one small VPS, nginx holding the certificate, the monitor behind it, your application behind the monitor.

```
internet ──► nginx :443 (TLS) ──► monitor :8080 ──► your app :9000
```

## 1. Size the server

A 1 vCPU / 1 GB VPS handles a small site comfortably: the monitor adds about 1.6 ms per request and uses ~65 MB of memory. Give it 2 GB if the site is busy or you run the AI analysis often.

## 2. Prepare the host

```bash
adduser --system --group monitor
apt update && apt install -y docker.io docker-compose-plugin nginx certbot python3-certbot-nginx
```

Run the application you are protecting on `127.0.0.1:9000` and make sure it listens on loopback only.

## 3. Install the monitor

```bash
mkdir -p /opt/soc-employee-sm && cd /opt/soc-employee-sm
# copy this project here (git clone, scp, or unzip)
cp .env.example .env
$EDITOR .env
```

The settings that matter in production:

```ini
UPSTREAM_URL=http://127.0.0.1:9000
MODE=alert
LISTEN_PORT=8080
DASHBOARD_PASSWORD=<long random password>
SECRET_KEY=<long random string>
TRUST_PROXY_HEADERS=true
DATABASE_PATH=/data/events.db
TELEGRAM_ENABLED=true
TELEGRAM_BOT_TOKEN=<from @BotFather>
TELEGRAM_CHAT_ID=<your numeric id>
GEMINI_API_KEY=<from Google AI Studio>
DIGEST_TIME=08:00
```

Start it:

```bash
docker compose up -d --build
docker compose logs -f monitor
```

The health endpoint should answer `{"status":"up"}`:

```bash
curl -s http://127.0.0.1:8080/_monitor/health
```

## 4. Put nginx in front

`/etc/nginx/sites-available/shop`:

```nginx
server {
    listen 80;
    server_name shop.example.com;
    location / { return 301 https://$host$request_uri; }
}

server {
    listen 443 ssl http2;
    server_name shop.example.com;

    ssl_certificate     /etc/letsencrypt/live/shop.example.com/fullchain.pem;
    ssl_certificate_key /etc/letsencrypt/live/shop.example.com/privkey.pem;

    client_max_body_size 4m;

    location / {
        proxy_pass http://127.0.0.1:8080;
        proxy_http_version 1.1;
        proxy_set_header Host              $host;
        proxy_set_header X-Real-IP         $remote_addr;
        proxy_set_header X-Forwarded-For   $proxy_add_x_forwarded_for;
        proxy_set_header X-Forwarded-Proto $scheme;
        proxy_set_header X-Forwarded-Host  $host;
        proxy_read_timeout 60s;
        proxy_buffering off;
    }
}
```

```bash
ln -s /etc/nginx/sites-available/shop /etc/nginx/sites-enabled/shop
nginx -t && systemctl reload nginx
certbot --nginx -d shop.example.com
```

`proxy_buffering off` matters: the monitor streams responses, and buffering would hide the streaming.

**Real client IPs.** With `TRUST_PROXY_HEADERS=true` the monitor takes the first address in `X-Forwarded-For`, which nginx sets from `$remote_addr`. Keep `X-Forwarded-For` set exactly once at the edge: if you put a CDN in front, add its ranges to nginx's `set_real_ip_from` so the header is trustworthy. A wrong client IP makes brute-force detection and incident grouping useless.

## 5. Start in alert mode

Leave `MODE=alert` for at least a week. Read the dashboard daily, tune thresholds, and add rules for your own application's routes. Only then consider `MODE=block`, and only for `high` and above:

```ini
MODE=block
BLOCK_MIN_SEVERITY=high
```

Block mode returns a plain 403 page and records the event as blocked. Test it on a staging copy first; a rule that is too eager will lock real visitors out of the pages it matches.

## 6. Keep it running

- `restart: unless-stopped` is already in `docker-compose.yml`.
- Back up `data/` (the SQLite database and its `-wal` file) with a nightly copy: `sqlite3 data/events.db ".backup /backup/events-$(date +%F).db"`.
- Watch the monitor itself: the `/health` endpoint of your *site* is monitored; add an external uptime check on `https://shop.example.com/_monitor/health` (it answers without a password) so you hear when the monitor dies.
- Log rotation: the container writes access logs to stdout, so configure Docker's `json-file` limits in `/etc/docker/daemon.json`.
- Time zone: the container runs in UTC. Set `TZ=Africa/Cairo` in `.env` and add `environment: [TZ]` to the compose service so alert times and the digest hour match your day.

## 7. Without Docker

```bash
cd /opt/soc-employee-sm
python3 -m venv .venv && .venv/bin/pip install -r requirements.txt
```

`/etc/systemd/system/soc-employee-sm.service`:

```ini
[Unit]
Description=SOC-EMPLOYEE-SM
After=network.target

[Service]
User=monitor
WorkingDirectory=/opt/soc-employee-sm
EnvironmentFile=/opt/soc-employee-sm/.env
ExecStart=/opt/soc-employee-sm/.venv/bin/gunicorn --workers 1 --threads 8 --bind 127.0.0.1:8080 --timeout 60 soc_employee_sm.wsgi:app
Restart=always

[Install]
WantedBy=multi-user.target
```

```bash
systemctl daemon-reload && systemctl enable --now soc-employee-sm
```

One worker process is deliberate: the counters, cooldowns and caches live in memory, and threads give you the concurrency you need.

## 8. Tuning the detection for a real site

- Raise `FLOOD_THRESHOLD` if you serve many requests from one address (a school, an office, a proxy).
- Add your own login paths to `LOGIN_PATHS` so brute force covers them.
- Add probe rules for your CMS if it is not WordPress.
- Set `ALERT_MIN_SEVERITY=high` if the phone gets noisy; the dashboard still records everything.
- `AI_MAX_CALLS_PER_HOUR` protects your Gemini quota; the digest still arrives when the cap is hit.

## 9. If something breaks

| Symptom | Check |
| --- | --- |
| 502 from nginx | is the monitor running? `docker compose logs monitor` |
| 502 from the monitor | is the app on `127.0.0.1:9000`? `curl -I http://127.0.0.1:9000` |
| Dashboard asks for a password in a loop | `SECRET_KEY` changed between restarts, or cookies blocked |
| All clients show as `127.0.0.1` | `TRUST_PROXY_HEADERS` or the nginx `X-Forwarded-For` header |
| No Telegram messages | token, chat id, and that the bot was started by that chat |
| Alerts say "AI analysis is off" | `GEMINI_API_KEY`, `AI_ANALYSIS_ENABLED`, or the hourly cap |

---

© 2026 Mohamed Abu Al-Saud Izzat. All rights reserved. · @A_Y_TR

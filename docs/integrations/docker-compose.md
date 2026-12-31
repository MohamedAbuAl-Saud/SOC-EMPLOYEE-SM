# Docker Compose: app and monitor together

Use this when both the site and the monitor run in containers on the same host.

## Steps

1. Put both services on one compose network, for example next to your app:

```yaml
services:
  app:
    image: your-app:latest
    restart: unless-stopped
    expose:
      - "3000"

  monitor:
    build: ./soc-employee-sm
    restart: unless-stopped
    env_file: ./soc-employee-sm/.env
    environment:
      UPSTREAM_URL: http://app:3000
      DATABASE_PATH: /data/events.db
    ports:
      - "8080:8080"
    volumes:
      - ./data:/data
    depends_on:
      - app
```

2. In `soc-employee-sm/.env`:

```ini
UPSTREAM_URL=http://app:3000
DASHBOARD_PASSWORD=change-this-password
SECRET_KEY=change-this-to-a-long-random-string
TELEGRAM_ENABLED=true
TELEGRAM_BOT_TOKEN=...
TELEGRAM_CHAT_ID=...
```

3. Start and verify:

```bash
docker compose up -d --build
curl -s http://localhost:8080/_monitor/health
docker compose logs -f monitor
```

4. Only the monitor publishes a port. Your app stays on the internal network, so nobody can reach it around the monitor.

## Notes

- The monitor needs one worker process: the compose file already starts gunicorn with `--workers 1 --threads 8`. Do not add `--preload`.
- Keep `data/` on a volume, or you lose the event history on every rebuild.
- Set `TZ` in the environment if you want alert times and `DIGEST_TIME` in local time.

## You are running in 3 minutes.

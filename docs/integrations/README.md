# Drop-in setups

One short page per common deployment. Each one starts from a working site, puts the monitor in front of it without touching its code, and ends with the time it takes.

| Setup | Page | Time |
| --- | --- | --- |
| Docker Compose, app and monitor together | [docker-compose.md](docker-compose.md) | 3 minutes |
| nginx in front, app behind | [nginx.md](nginx.md) | 5 minutes |
| Apache in front, app behind | [apache.md](apache.md) | 5 minutes |
| Node.js and Next.js | [node-nextjs.md](node-nextjs.md) | 5 minutes |
| Flask and Django | [python-flask-django.md](python-flask-django.md) | 5 minutes |
| PHP (nginx + php-fpm or Apache) | [php.md](php.md) | 5 minutes |

Every page assumes the same shape:

```
client ──► monitor :8080 ──► your app
```

The monitor is the only thing the visitor talks to. It forwards each request to `UPSTREAM_URL` and streams the answer back untouched.

Before you start, from the project folder:

```bash
cp .env.example .env
$EDITOR .env          # set UPSTREAM_URL, DASHBOARD_PASSWORD, SECRET_KEY
docker compose up -d --build      # or: python run.py
```

Then open `http://<host>:8080/_monitor` and sign in with `DASHBOARD_PASSWORD`.

If your site also wants the browser error reporter, add the snippet to your pages:

```html
<script src="/soc-watch.js" data-site-key="YOUR_SITE_KEY" data-endpoint="/_monitor/report"></script>
```

Copy `client/soc-watch.js` to the site's static folder, set `SITE_KEY` in `.env` to the same value, and front-end errors and failed 5xx requests will appear in the dashboard as error events.

---

© 2026 Mohamed Abu Al-Saud Izzat. All rights reserved. · @A_Y_TR

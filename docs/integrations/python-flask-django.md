# Flask and Django

Both frameworks work unchanged. Two settings make the forwarded headers honest, so URLs, redirects and CSRF checks behave as if the request came directly.

## Steps

1. Run the app on loopback with a production server:

```bash
gunicorn myapp.wsgi:application --bind 127.0.0.1:9000 --workers 3
```

2. Start the monitor pointing at it:

```bash
cd soc-employee-sm
cp .env.example .env
sed -i 's|^UPSTREAM_URL=.*|UPSTREAM_URL=http://127.0.0.1:9000|' .env
$EDITOR .env
docker compose up -d --build
```

3. Tell the framework to trust the forwarded headers.

**Flask**

```python
from werkzeug.middleware.proxy_fix import ProxyFix

app.wsgi_app = ProxyFix(app.wsgi_app, x_for=1, x_proto=1, x_host=1)
```

**Django** (`settings.py`)

```python
USE_X_FORWARDED_HOST = True
SECURE_PROXY_SSL_HEADER = ("HTTP_X_FORWARDED_PROTO", "https")
CSRF_TRUSTED_ORIGINS = ["https://shop.example.com"]
ALLOWED_HOSTS = ["shop.example.com"]
```

4. Verify:

```bash
curl -s http://127.0.0.1:8080/_monitor/health
curl -s "http://127.0.0.1:8080/login?user=admin'%20OR%20'1'='1" > /dev/null
```

The second request must appear in the dashboard as `sqli-boolean-quote`, and the login page must still render normally.

## Notes

- Add your real login route to `LOGIN_PATHS` (for example `/accounts/login`) so brute force covers it.
- Django's admin lives at `/admin`. The `probe-admin-panel` rule targets `/administrator` and management consoles, not `/admin`, so your own admin does not alert. If you want it watched, add a rule for it.
- If you serve large uploads, raise `MAX_BODY_BYTES` above your framework's own upload limit, otherwise the monitor refuses the body before Django or Flask sees it.
- Do not enable `MODE=block` until you have run in alert mode for a week; a POST form that contains a quote can look like injection to a rule that is too eager.

## You are running in 5 minutes.

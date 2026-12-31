# nginx in front of the monitor

Use this when nginx already terminates TLS for your site. The monitor takes over the `proxy_pass` that used to point at your app.

## Steps

1. Start the monitor on loopback, pointing at the app:

```bash
cd soc-employee-sm
cp .env.example .env
sed -i 's|^UPSTREAM_URL=.*|UPSTREAM_URL=http://127.0.0.1:9000|' .env
$EDITOR .env      # DASHBOARD_PASSWORD, SECRET_KEY
docker compose up -d --build
```

2. Change the site's `location /` to point at the monitor instead of the app:

```nginx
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

3. Reload and verify:

```bash
nginx -t && systemctl reload nginx
curl -sI https://shop.example.com/ | head -3
curl -s http://127.0.0.1:8080/_monitor/health
```

4. Send a test payload and watch the dashboard:

```bash
curl -s "https://shop.example.com/search?q=1%20UNION%20SELECT%20pass%20FROM%20users" > /dev/null
```

## Notes

- `proxy_buffering off` keeps the monitor's streamed responses streaming.
- Keep `TRUST_PROXY_HEADERS=true`; the monitor reads the first address in `X-Forwarded-For`. If a CDN sits in front, add its ranges with `set_real_ip_from` so the header cannot be forged by a client.
- If your app is on another host, set `UPSTREAM_URL` to it and keep the app behind a firewall rule that only accepts the monitor's address.

## You are running in 5 minutes.

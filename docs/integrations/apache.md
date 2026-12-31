# Apache in front of the monitor

Use this when Apache is your edge server. Same shape as nginx: the visitor reaches Apache, Apache forwards to the monitor, the monitor forwards to the app.

## Steps

1. Start the monitor:

```bash
cd soc-employee-sm
cp .env.example .env
sed -i 's|^UPSTREAM_URL=.*|UPSTREAM_URL=http://127.0.0.1:9000|' .env
$EDITOR .env
docker compose up -d --build
```

2. Enable the proxy modules and point the virtual host at the monitor:

```bash
a2enmod proxy proxy_http headers ssl
```

```apache
<VirtualHost *:443>
    ServerName shop.example.com
    SSLEngine on
    SSLCertificateFile      /etc/letsencrypt/live/shop.example.com/fullchain.pem
    SSLCertificateKeyFile   /etc/letsencrypt/live/shop.example.com/privkey.pem

    ProxyPreserveHost On
    ProxyPass        /  http://127.0.0.1:8080/  retry=0
    ProxyPassReverse /  http://127.0.0.1:8080/

    RequestHeader set X-Forwarded-Proto "https"
    RequestHeader set X-Forwarded-Host  "%{Host}i"

    LimitRequestBody 4194304
</VirtualHost>
```

3. Reload and verify:

```bash
apachectl configtest && systemctl reload apache2
curl -sI https://shop.example.com/ | head -3
curl -s http://127.0.0.1:8080/_monitor/health
```

## Notes

- `ProxyPreserveHost On` keeps the site's own `Host` header, which many frameworks need for routing and cookies.
- Apache adds `X-Forwarded-For` itself; the monitor reads its first address. Leave `TRUST_PROXY_HEADERS=true` only when Apache is the first thing the visitor reaches.
- `retry=0` makes an unreachable backend fail fast into the monitor's own error page instead of retrying for a minute.
- Large uploads: raise `LimitRequestBody` and `MAX_BODY_BYTES` together, or the monitor will report oversized bodies that the edge already accepted.

## You are running in 5 minutes.

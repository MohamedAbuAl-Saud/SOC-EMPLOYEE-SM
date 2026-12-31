# PHP

PHP sites are usually served by nginx with php-fpm, or by Apache with `mod_php`. In both cases the monitor takes the public port and forwards to the web server that runs PHP.

## Steps

1. Keep the PHP site where it is, on loopback, for example nginx on `127.0.0.1:9000`:

```nginx
server {
    listen 127.0.0.1:9000;
    root /var/www/shop/public;
    index index.php;
    location ~ \.php$ {
        include snippets/fastcgi-php.conf;
        fastcgi_pass unix:/run/php/php8.2-fpm.sock;
    }
}
```

2. Start the monitor pointing at that port:

```bash
cd soc-employee-sm
cp .env.example .env
sed -i 's|^UPSTREAM_URL=.*|UPSTREAM_URL=http://127.0.0.1:9000|' .env
$EDITOR .env
docker compose up -d --build
```

3. Make the monitor the public server:

```nginx
server {
    listen 443 ssl http2;
    server_name shop.example.com;
    ssl_certificate     /etc/letsencrypt/live/shop.example.com/fullchain.pem;
    ssl_certificate_key /etc/letsencrypt/live/shop.example.com/privkey.pem;
    client_max_body_size 8m;

    location / {
        proxy_pass http://127.0.0.1:8080;
        proxy_set_header Host $host;
        proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;
        proxy_set_header X-Forwarded-Proto $scheme;
        proxy_buffering off;
    }
}
```

4. Verify a probe and a real page:

```bash
curl -s -o /dev/null -w '%{http_code}\n' https://shop.example.com/wp-login.php
curl -s -o /dev/null -w '%{http_code}\n' https://shop.example.com/
```

The first lands in the dashboard as `probe-wordpress-login`; the second must be your normal home page.

## WordPress and Joomla notes

- `wp-login.php` and `xmlrpc.php` are watched by default, which is what you want: those are the two endpoints WordPress brute force uses.
- If your site is WordPress and you want the login attempts blocked after a threshold, set `LOGIN_PATHS=/,/wp-login.php` and use `MODE=block` with `BLOCK_MIN_SEVERITY=high`.
- Session cookies survive the proxy untouched; the monitor does not rewrite them.

## PHP-FPM behind Apache

If Apache runs PHP directly, put the monitor in front of Apache on `127.0.0.1:9000` and follow `apache.md` for the public side.

## You are running in 5 minutes.

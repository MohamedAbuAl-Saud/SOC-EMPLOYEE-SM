# Node.js and Next.js

Your Node process keeps running exactly as it does today, on `127.0.0.1:3000`. The monitor becomes the public door.

## Steps

1. Start the app on loopback only:

```bash
PORT=3000 HOSTNAME=127.0.0.1 npm start
```

2. Start the monitor pointing at it:

```bash
cd soc-employee-sm
cp .env.example .env
sed -i 's|^UPSTREAM_URL=.*|UPSTREAM_URL=http://127.0.0.1:3000|' .env
$EDITOR .env       # DASHBOARD_PASSWORD, SECRET_KEY, TELEGRAM_*
docker compose up -d --build
```

3. Point the public port at the monitor instead of the app, for example in nginx:

```nginx
location / {
    proxy_pass http://127.0.0.1:8080;
    proxy_http_version 1.1;
    proxy_set_header Host $host;
    proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;
    proxy_set_header X-Forwarded-Proto $scheme;
    proxy_buffering off;
}
```

4. Add the browser reporter to the layout so client-side errors and failed API calls reach the dashboard:

```html
<script src="/soc-watch.js" data-site-key="YOUR_SITE_KEY" data-endpoint="/_monitor/report"></script>
```

Copy `client/soc-watch.js` into `public/`, and set `SITE_KEY` in `.env` to the same value.

## Next.js notes

- If the app uses `next start` behind a proxy, it needs to trust the forwarded host. In `next.config.js` nothing is required for plain HTTP forwarding, but cookies marked `Secure` require `X-Forwarded-Proto: https`, which nginx sets.
- Server actions and websockets: the monitor forwards normal HTTP/1.1 requests. If you use websockets, terminate them at nginx and keep them off the monitor's path (`location /socket.io { proxy_pass http://127.0.0.1:3000; }`), because the monitor does not upgrade connections.
- Streaming responses (React Server Components) work: the monitor streams the body back without buffering.

## You are running in 5 minutes.

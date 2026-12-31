# Running the monitor in front of your Vercel site

The addresses in this guide are the ones from this deployment. Replace them with your own site and your own subdomain; the shape of the setup is what matters.

Your site stays on Vercel. The monitor runs on a small Ubuntu server and becomes the front door: a visitor reaches the server, the monitor inspects the request, and only then does it fetch the page from Vercel.

```
visitor -> your server (nginx + monitor) -> mohamed-abualsaud.vercel.app
```

The deployment target is the subdomain only: `soc.mohamed-abualsaud.com`. One config file, `nginx-soc-subdomain.conf`.

**What this setup never touches:** the Vercel project, its files, its deployment, the apex domain `mohamed-abualsaud.com`, and the `www` record. Nothing is pasted into the site. The monitor runs on a separate server, and the subdomain is the only DNS record you add.

## What you need

- A VPS with Ubuntu 22.04 or 24.04, 1 GB RAM is enough (about 4-6 USD a month).
- The domain's DNS managed where you bought it.
- Your site's Vercel address: `https://mohamed-abualsaud.vercel.app`.

## Step 1 - create the server and log in

Create the VPS at any provider (Hetzner, DigitalOcean, Contabo, Oracle). Choose Ubuntu 24.04, then from your computer:

```bash
ssh root@YOUR_SERVER_IP
```

## Step 2 - point the subdomain at the server

In your DNS panel add one record:

```
Type: A     Name: soc     Value: YOUR_SERVER_IP     TTL: 300
```

Check it before going further (it can take a few minutes):

```bash
dig +short soc.mohamed-abualsaud.com
```

## Step 3 - install the basics

```bash
apt update && apt upgrade -y
apt install -y docker.io docker-compose-plugin nginx certbot python3-certbot-nginx git unzip
systemctl enable --now docker nginx
```

## Step 4 - put the monitor on the server

Copy the project zip to the server (from your computer, in the folder that holds it):

```bash
scp soc-employee-sm-1.0.1.zip root@YOUR_SERVER_IP:/opt/
```

Back on the server, one command:

```bash
cd /opt && unzip soc-employee-sm-1.0.1.zip && cd soc-employee-sm
sudo bash install.sh
```

The installer asks six things and explains each one: the site to protect, the Telegram bot token, the chat id (it reads it from your bot), the console path you choose, the console password, and whether to enable the SOC analyst team. It then installs Docker if needed, writes `.env` with mode 600, installs the systemd service `soc-employee-sm`, builds the image and waits until the monitor answers.

If you would rather answer nothing:

```bash
sudo bash install.sh --upstream https://mohamed-abualsaud.vercel.app --path soc --yes
```

Check it is alive:

```bash
soc-employee-sm status
curl -s http://127.0.0.1:8080/soc/health
```

You should see `{"status":"up"}`. If you see `down`, the monitor cannot reach Vercel: check that `UPSTREAM_URL` has no trailing slash.

## Step 5 - put nginx in front with HTTPS

```bash
cp deploy/nginx-soc-subdomain.conf /etc/nginx/sites-available/soc
sed -i 's/soc.mohamed-abualsaud.com/soc.YOUR-DOMAIN.com/g' /etc/nginx/sites-available/soc
ln -s /etc/nginx/sites-available/soc /etc/nginx/sites-enabled/soc
rm -f /etc/nginx/sites-enabled/default
nginx -t && systemctl reload nginx
certbot --nginx -d soc.YOUR-DOMAIN.com
```

Open `https://soc.YOUR-DOMAIN.com`. Your Vercel site should render exactly as before, now served through the monitor.

## Step 6 - sign in

1. Open `https://soc.YOUR-DOMAIN.com/<the path you chose>` (for example `/soc`) and type the password the installer printed. There is no username field.
2. In the admin console create an analyst account for read-only viewing.
3. Leave the alert switches as they are until you have seen a day of traffic, then mute the types you do not care about under Admin, Alert switches.

That console is the SOC view: incidents, the event log, the analyst findings, the PDF export, blocked addresses and the audit log, reachable from any device.

The optional badge (`deploy/soc-badge.html`) is **not part of this setup**. It is only a small "Protected by SOC-EMPLOYEE-SM" link, and adding it would mean editing the site, which this plan does not do. Keep the file unused unless you ask for it later.

## Step 6b - let it read the server logs too

The monitor watches its own traffic. To also watch what nginx, sshd and the system write, mount the host logs into the container (already in `deploy/docker-compose.yml`) and keep these settings:

```ini
LOG_WATCH_ENABLED=true
LOG_SOURCES=/logs/nginx/access.log,/logs/nginx/error.log,/logs/auth/auth.log
LOG_WATCH_INTERVAL_SECONDS=15
```

Then restart:

```bash
docker compose up -d
```

What it reads: nginx access lines are run through the same detection rules as live traffic, so an attack that reached the server before the monitor was installed still becomes an incident; 5xx responses in the access log become error events; `[error]` lines in the nginx error log become error events with the client address when present; failed SSH passwords in the auth log become one grouped incident per source address. Offsets are stored, so a restart never re-reads the same lines.

The admin console status page shows how many lines were read and how many matches came out of them.

## Step 7 - confirm it really watches

From your own computer:

```bash
curl -s "https://soc.YOUR-DOMAIN.com/?q=1%20UNION%20SELECT%20pass%20FROM%20users" > /dev/null
```

Within a second the dashboard shows an incident and Telegram shows an alert. The Vercel page itself is untouched.

## Step 8 - the main domain is out of scope

The apex domain and `www` stay exactly as they are: still served by Vercel, with no DNS change and no proxy in front. Nothing in this guide edits the Vercel project or the site's files. If you ever want the main domain behind the monitor, that is a separate decision with its own risks, and it is not part of this setup.

## Step 9 - keep it running

The installer already installed and enabled the systemd service, so the monitor starts on boot and restarts itself if it stops.

```bash
systemctl status soc-employee-sm        is the service healthy
journalctl -u soc-employee-sm -f        the live log
soc-employee-sm restart                 restart it
soc-employee-sm password                change the console password, no restart needed
soc-employee-sm path my-console         move the console to another path
```

`screen` is only useful if you want a terminal you can detach from while watching the log: `screen -S monitor`, then `soc-employee-sm logs`, then Ctrl-A D to leave it running.

## What the monitor never does

- It does not modify the Vercel project, its build, its deployment or its files.
- It does not change the apex domain, `www`, or any DNS record other than the `soc` record.
- It does not need any code, script or badge inside the site.
- It reads requests that arrive at the subdomain, and forwards them to Vercel unchanged.

## What this does and does not cover

- Covers every HTTP request that reaches your domain: SQL injection, XSS, command injection, scanners (nmap, nikto, sqlmap, nuclei and similar), probe paths, directory brute force, floods, oversized requests, plus site errors and downtime.
- Does not cover a port scan of the server itself, because those packets never reach the web server. Use the provider's firewall or `ufw` for that.
- Vercel's own infrastructure still serves the page; the monitor is the door in front of it.

---

© 2026 Mohamed Abu Al-Saud Izzat. All rights reserved. · @A_Y_TR

© 2026 Mohamed Abu Al-Saud Izzat. All rights reserved. @A_Y_TR

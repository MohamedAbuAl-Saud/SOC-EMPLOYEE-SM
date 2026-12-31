#!/usr/bin/env bash
# SOC-EMPLOYEE-SM
# © 2026 Mohamed Abu Al-Saud Izzat. All rights reserved. @A_Y_TR
set -euo pipefail

APP_VERSION="1.1.1"
PORT="${MONITOR_PORT:-8080}"
DIR="${INSTALL_DIR:-/opt/soc-employee-sm}"
UPSTREAM="${UPSTREAM_URL:-}"
CONSOLE_PATH="${CONSOLE_PATH:-}"
CONSOLE_PASSWORD="${CONSOLE_PASSWORD:-}"
ADMIN_PASSWORD="${ADMIN_PASSWORD:-}"
TELEGRAM_TOKEN="${TELEGRAM_BOT_TOKEN:-}"
TELEGRAM_CHAT="${TELEGRAM_CHAT_ID:-}"
GEMINI_KEY="${GEMINI_API_KEY:-}"
ANALYST=""
SYSTEMD_DIR="${SYSTEMD_DIR:-/etc/systemd/system}"
BIN_DIR="${BIN_DIR:-/usr/local/bin}"
DRY_RUN=0
ASSUME_YES=0
UNINSTALL=0
PURGE=0

usage() {
  cat <<'USAGE'
SOC-EMPLOYEE-SM installer

  sudo bash install.sh                      guided install, asks six short questions
  sudo bash install.sh --yes                accept every default, no questions
  sudo bash install.sh --dry-run            check the host and print the plan, change nothing

Options
  --upstream URL        the site the monitor protects
  --path NAME           console path without the leading slash (default _monitor)
  --password VALUE      console password (default: generated)
  --admin-password V    admin password for the admin section (default: generated)
  --telegram-token T    bot token from @BotFather
  --chat-id ID          Telegram chat id for alerts
  --gemini-key K        Gemini API key for the analyst team
  --analyst yes|no      enable the SOC analyst team (default yes)
  --dir PATH            install directory (default /opt/soc-employee-sm)
  --port PORT           local port the monitor listens on (default 8080)
  --yes                 do not ask anything
  --dry-run             only check prerequisites and print what would happen
  --uninstall           stop and remove the service, the command and the unit file
  --purge               with --uninstall, also delete the install directory and its database
  --help                this text
USAGE
}

log() { printf '\n\033[1;34m==>\033[0m %s\n' "$1"; }
step() { printf '\n\033[1m%s\033[0m\n' "$1"; }
note() { printf '    %s\n' "$1"; }
warn() { printf '\033[1;33m[!]\033[0m %s\n' "$1"; }
die() { printf '\033[1;31m[x]\033[0m %s\n' "$1" >&2; exit 1; }

while [ $# -gt 0 ]; do
  case "$1" in
    --dir) DIR="$2"; shift 2 ;;
    --port) PORT="$2"; shift 2 ;;
    --upstream) UPSTREAM="$2"; shift 2 ;;
    --path) CONSOLE_PATH="$2"; shift 2 ;;
    --password) CONSOLE_PASSWORD="$2"; shift 2 ;;
    --admin-password) ADMIN_PASSWORD="$2"; shift 2 ;;
    --telegram-token) TELEGRAM_TOKEN="$2"; shift 2 ;;
    --chat-id) TELEGRAM_CHAT="$2"; shift 2 ;;
    --gemini-key) GEMINI_KEY="$2"; shift 2 ;;
    --analyst) ANALYST="$2"; shift 2 ;;
    --yes|-y) ASSUME_YES=1; shift ;;
    --dry-run) DRY_RUN=1; shift ;;
    --uninstall) UNINSTALL=1; shift ;;
    --purge) PURGE=1; shift ;;
    --help|-h) usage; exit 0 ;;
    *) die "unknown option: $1 (try --help)" ;;
  esac
done

ask() {
  local prompt="$1" default="$2" answer
  if [ "$ASSUME_YES" -eq 1 ]; then printf '%s' "$default"; return; fi
  read -r -p "    $prompt [$default]: " answer || true
  printf '%s' "${answer:-$default}"
}

ask_secret() {
  local prompt="$1" default="$2" answer
  if [ "$ASSUME_YES" -eq 1 ]; then printf '%s' "$default"; return; fi
  read -r -s -p "    $prompt: " answer || true
  printf '\n' >&2
  printf '%s' "${answer:-$default}"
}

yesno() {
  local prompt="$1" default="$2" answer
  if [ "$ASSUME_YES" -eq 1 ]; then
    case "$default" in [yY]*) printf 'yes' ;; *) printf 'no' ;; esac
    return
  fi
  read -r -p "    $prompt [$default]: " answer || true
  answer="${answer:-$default}"
  case "$answer" in
    [yY]*) printf 'yes' ;;
    *) printf 'no' ;;
  esac
}

secret() {
  if command -v openssl >/dev/null 2>&1; then openssl rand -hex 24; else head -c 32 /dev/urandom | od -An -tx1 | tr -d ' \n'; fi
}

valid_path() {
  case "$1" in
    */*|"") return 1 ;;
  esac
  printf '%s' "$1" | grep -Eq '^[A-Za-z0-9_][A-Za-z0-9._-]{2,39}$'
}

log "SOC-EMPLOYEE-SM $APP_VERSION installer"

if [ "$UNINSTALL" -eq 1 ]; then
  [ "$(id -u)" -eq 0 ] || die "run this with sudo, it removes the service and the command"
  log "stopping and removing the service"
  systemctl stop soc-employee-sm >/dev/null 2>&1 || true
  systemctl disable soc-employee-sm >/dev/null 2>&1 || true
  rm -f "$SYSTEMD_DIR/soc-employee-sm.service"
  systemctl daemon-reload >/dev/null 2>&1 || true
  systemctl reset-failed soc-employee-sm >/dev/null 2>&1 || true
  note "removed $SYSTEMD_DIR/soc-employee-sm.service"
  rm -f "$BIN_DIR/soc-employee-sm"
  note "removed $BIN_DIR/soc-employee-sm"
  if command -v docker >/dev/null 2>&1; then
    docker image rm "soc-employee-sm:$APP_VERSION" >/dev/null 2>&1 || true
    note "removed the local image soc-employee-sm:$APP_VERSION"
  fi
  if [ "$PURGE" -eq 1 ]; then
    umount "$DIR/data" >/dev/null 2>&1 || true
    rm -rf "$DIR" 2>/dev/null || true
    if [ -e "$DIR" ]; then
      warn "some of $DIR is still in use and was not removed"
      note "left behind: $(ls -d "$DIR"/* 2>/dev/null | tr '\n' ' ')"
      exit 1
    fi
    note "removed $DIR, including the database and .env"
  else
    note "kept $DIR: the database, the rules and .env are still there"
    note "run 'sudo bash install.sh --uninstall --purge' to remove it too"
  fi
  printf '\nSOC-EMPLOYEE-SM %s is no longer installed.\n\n' "$APP_VERSION"
  exit 0
fi

if [ "$(id -u)" -ne 0 ]; then
  die "run this with sudo, it installs Docker and writes to $DIR"
fi

PKG=""
for candidate in apt-get dnf yum zypper; do
  if command -v "$candidate" >/dev/null 2>&1; then PKG="$candidate"; break; fi
done
[ -n "$PKG" ] || die "no supported package manager found (apt-get, dnf, yum or zypper). Install Docker yourself and re-run with --yes."
command -v python3 >/dev/null 2>&1 || die "python3 is required; install Python 3.10 or newer with your package manager"
python3 - <<'PYCHECK' || die "SOC-EMPLOYEE-SM needs Python 3.10 or newer"
import sys
raise SystemExit(0 if sys.version_info[:2] >= (3, 10) else 1)
PYCHECK
if [ ! -f docker-compose.yml ] || [ ! -f .env.example ]; then
  die "run install.sh from inside the unpacked soc-employee-sm folder"
fi

. /etc/os-release 2>/dev/null || true
HOST_NAME="${PRETTY_NAME:-unknown}"

log "checking the host"
ARCH="$(uname -m)"
MEM_MB="$(free -m | awk '/Mem:/ {print $2}')"
DISK_KB="$(df -Pk / | awk 'NR==2 {print $4}')"
DISK_MB=$((DISK_KB / 1024))
note "system      : $HOST_NAME ($ARCH)"
note "package mgr : $PKG"
note "python      : $(python3 -c 'import sys; print("%d.%d" % sys.version_info[:2])')"
note "memory      : ${MEM_MB} MB"
note "disk free   : ${DISK_MB} MB"
note "docker      : $(command -v docker >/dev/null 2>&1 && docker --version || echo 'not installed, will install')"
note "install dir : $DIR"
note "port        : $PORT"

[ "$MEM_MB" -ge 512 ] || die "at least 512 MB of memory is required, 1024 MB is recommended (found ${MEM_MB} MB)"
[ "$MEM_MB" -ge 1024 ] || warn "less than 1024 MB of memory; it will run, but Docker builds may be slow"
[ "$DISK_MB" -ge 2048 ] || warn "less than 2048 MB of disk free; the image build needs about that much"
case "$ARCH" in
  x86_64|aarch64|arm64) ;;
  *) warn "unsupported architecture $ARCH; the containers are built for x86_64 and arm64" ;;
esac

step "Step 1 of 6  Your site"
note "The monitor sits in front of this site and forwards every request to it."
note "Use the address visitors type, for example https://your-site.com."
if [ -z "$UPSTREAM" ]; then
  UPSTREAM="$(ask 'Site to protect' 'https://example.com')"
fi
case "$UPSTREAM" in
  http://*|https://*) ;;
  *) die "the upstream must start with http:// or https://" ;;
esac
UPSTREAM="${UPSTREAM%/}"

step "Step 2 of 6  Telegram alerts (optional)"
note "Alerts go to a bot you own. To create one:"
note "  1. In Telegram, open @BotFather and send /newbot"
note "  2. Give it a name and a username; it replies with a token like 123456:AAH..."
note "  3. Paste that token here. Press Enter to skip alerts for now."
if [ -z "$TELEGRAM_TOKEN" ]; then
  TELEGRAM_TOKEN="$(ask 'Bot token (Enter to skip)' '')"
fi
if [ -n "$TELEGRAM_TOKEN" ]; then
  step "Step 3 of 6  Where the alerts are delivered"
  note "Send any message to your new bot in Telegram first, then continue."
  if [ -z "$TELEGRAM_CHAT" ]; then
    note "Reading the last chat that wrote to this bot..."
    TELEGRAM_CHAT="$(curl -fsS "https://api.telegram.org/bot${TELEGRAM_TOKEN}/getUpdates" 2>/dev/null \
      | python3 -c 'import json,sys; data=json.load(sys.stdin); print(data["result"][-1]["message"]["chat"]["id"])' 2>/dev/null || true)"
    if [ -n "$TELEGRAM_CHAT" ]; then
      note "Found chat id $TELEGRAM_CHAT"
      if [ "$(yesno 'Use this chat id?' 'Y')" = "no" ]; then
        TELEGRAM_CHAT=""
      fi
    fi
    if [ -z "$TELEGRAM_CHAT" ]; then
      note "If the bot has no message yet, get the id from @userinfobot in Telegram."
      TELEGRAM_CHAT="$(ask 'Chat id (Enter to skip alerts)' '')"
    fi
  fi
else
  step "Step 3 of 6  Where the alerts are delivered"
  note "Skipped, alerts are off. You can turn them on later in $DIR/.env."
  TELEGRAM_CHAT=""
fi

step "Step 4 of 6  Console path"
note "This is the private address of the admin console, for example"
note "  https://soc.your-site.com/my-console"
note "Pick something only you know. Type it without the leading slash."
if [ -z "$CONSOLE_PATH" ]; then
  while :; do
    CONSOLE_PATH="$(ask 'Console path' '_monitor')"
    CONSOLE_PATH="${CONSOLE_PATH#/}"
    if valid_path "$CONSOLE_PATH"; then break; fi
    warn "use 3 to 40 letters, digits, dots, dashes or underscores, with no slash"
    if [ "$ASSUME_YES" -eq 1 ]; then die "invalid console path: $CONSOLE_PATH"; fi
  done
fi
CONSOLE_PATH="${CONSOLE_PATH#/}"
valid_path "$CONSOLE_PATH" || die "invalid console path: $CONSOLE_PATH"
note "The console will answer at /$CONSOLE_PATH"

step "Step 5 of 6  Console password"
note "This is the password for the owner account, at least 8 characters."
note "Typing is hidden. Press Enter to accept a generated password."
if [ -z "$CONSOLE_PASSWORD" ]; then
  CONSOLE_PASSWORD="$(ask_secret 'Password (Enter for a generated one)' "$(secret)")"
  if [ "${#CONSOLE_PASSWORD}" -lt 8 ]; then
    warn "shorter than 8 characters, using a generated password instead"
    CONSOLE_PASSWORD="$(secret)"
  fi
fi
note "The password will be shown once at the end."

if [ -z "$ADMIN_PASSWORD" ]; then
  ADMIN_PASSWORD="$(ask_secret 'Admin password for the admin section (Enter for a generated one)' "$(secret)")"
  if [ "${#ADMIN_PASSWORD}" -lt 12 ]; then
    warn "shorter than 12 characters, using a generated password instead"
    ADMIN_PASSWORD="$(secret)"
  fi
fi
note "The admin section asks for it before it opens. It is shown once at the end."

step "Step 6 of 6  SOC analyst team"
note "The analyst team reviews every escalated incident: triage, investigation,"
note "source intel and reporting. It needs a Gemini API key. Without one the"
note "console, the alerts and the PDF reports still work."
if [ -z "$ANALYST" ]; then
  ANALYST="$(yesno 'Enable the SOC analyst team?' 'Y')"
fi
if [ "$ANALYST" = "yes" ] && [ -z "$GEMINI_KEY" ] && [ "$ASSUME_YES" -eq 0 ]; then
  step "The Gemini key (optional)"
  note "What it is: a free API key from Google that lets the tool read an incident and explain it."
  note "What it does here: after a rule fires, the analyst team asks Gemini for a plain-language"
  note "summary of what the attacker was trying to do and the next step to take. Without a key"
  note "everything else still works, and the console says the AI analysis is off."
  note ""
  note "Where to get it, one line at a time:"
  note "  1. Open https://aistudio.google.com/apikey in a browser"
  note "  2. Sign in with a Google account"
  note "  3. Press Create API key"
  note "  4. Choose or create a project when it asks"
  note "  5. Copy the key it shows (it starts with AIza)"
  note "  6. Paste it here and press Enter"
  note ""
  note "Press Enter with nothing to skip. You can add the key later in the console under Settings."
  GEMINI_KEY="$(ask_secret 'Gemini API key (Enter to skip)' '')"
  if [ -n "$GEMINI_KEY" ]; then
    note "Checking the key with Google..."
    GEMINI_STATUS="$(curl -s -o /dev/null -w '%{http_code}' -H "x-goog-api-key: $GEMINI_KEY" "https://generativelanguage.googleapis.com/v1beta/models" || echo 000)"
    case "$GEMINI_STATUS" in
      200) note "The key works. AI analysis will be on." ;;
      400|403) warn "Google rejected this key, so AI analysis stays off. You can add a working key later in the console."; GEMINI_KEY="" ;;
      000) warn "Google could not be reached from this server, so the key was not checked. It is saved and will be used if it is valid." ;;
      *) warn "Google answered $GEMINI_STATUS for this key. It is saved; if the analysis stays off, replace it in the console." ;;
    esac
  fi
fi

if [ "$DRY_RUN" -eq 1 ]; then
  log "dry run: nothing was changed"
  note "would install Docker if it is missing"
  note "would create $DIR/.env with UPSTREAM_URL=$UPSTREAM and generated secrets"
  note "would put the console at /$CONSOLE_PATH"
  note "would enable the analyst team: $ANALYST"
  note "would install the systemd service soc-employee-sm and the command soc-employee-sm"
  note "would build the image and wait for http://127.0.0.1:$PORT/$CONSOLE_PATH/health"
  exit 0
fi

if ! command -v docker >/dev/null 2>&1; then
  log "installing Docker with $PKG"
  case "$PKG" in
    apt-get)
      apt-get update -qq
      apt-get install -y -qq ca-certificates curl gnupg
      install -m 0755 -d /etc/apt/keyrings
      . /etc/os-release
      DOCKER_OS="ubuntu"
      [ "${ID:-ubuntu}" = "debian" ] && DOCKER_OS="debian"
      curl -fsSL "https://download.docker.com/linux/$DOCKER_OS/gpg" -o /etc/apt/keyrings/docker.asc
      chmod a+r /etc/apt/keyrings/docker.asc
      printf 'deb [arch=%s signed-by=/etc/apt/keyrings/docker.asc] https://download.docker.com/linux/%s %s stable\n' "$(dpkg --print-architecture)" "$DOCKER_OS" "${VERSION_CODENAME:-jammy}" > /etc/apt/sources.list.d/docker.list
      apt-get update -qq
      apt-get install -y -qq docker-ce docker-ce-cli containerd.io docker-buildx-plugin docker-compose-plugin
      ;;
    dnf|yum)
      "$PKG" install -y dnf-plugins-core curl
      "$PKG" config-manager --add-repo https://download.docker.com/linux/centos/docker-ce.repo
      "$PKG" install -y docker-ce docker-ce-cli containerd.io docker-buildx-plugin docker-compose-plugin
      ;;
    zypper)
      zypper --non-interactive install docker docker-compose curl
      ;;
  esac
  systemctl enable --now docker
fi
docker compose version >/dev/null 2>&1 || die "docker compose plugin is missing; install docker-compose-plugin"

log "preparing $DIR"
mkdir -p "$DIR/data"
for item in soc_employee_sm rules run.py Dockerfile docker-compose.yml requirements.txt pyproject.toml README.md LICENSE soc-employee-sm install.sh; do
  if [ -e "$item" ]; then cp -r "$item" "$DIR/"; fi
done
cp .env.example "$DIR/.env.example"
chmod +x "$DIR/soc-employee-sm" 2>/dev/null || true

if [ -f "$DIR/.env" ]; then
  warn "$DIR/.env already exists, keeping it (delete it to start over)"
else
  log "writing $DIR/.env"
  {
    sed -e "s|^UPSTREAM_URL=.*|UPSTREAM_URL=$UPSTREAM|" \
        -e "s|^LISTEN_PORT=.*|LISTEN_PORT=$PORT|" \
        -e "s|^DASHBOARD_PATH=.*|DASHBOARD_PATH=/$CONSOLE_PATH|" \
        -e "s|^DASHBOARD_PASSWORD=.*|DASHBOARD_PASSWORD=$CONSOLE_PASSWORD|" \
        -e "s|^ADMIN_PASSWORD=.*|ADMIN_PASSWORD=$ADMIN_PASSWORD|" \
        -e "s|^SECRET_KEY=.*|SECRET_KEY=$(secret)|" \
        -e "s|^SITE_KEY=.*|SITE_KEY=$(secret)|" \
        -e "s|^ANALYST_ENABLED=.*|ANALYST_ENABLED=$([ "$ANALYST" = "yes" ] && echo true || echo false)|" \
        -e "s|^DATABASE_PATH=.*|DATABASE_PATH=/data/events.db|" \
        .env.example
    printf 'TZ=%s\n' "$(cat /etc/timezone 2>/dev/null || echo UTC)"
    printf 'TIMEZONE=%s\n' "$(cat /etc/timezone 2>/dev/null || echo UTC)"
  } > "$DIR/.env"
  if [ -n "$TELEGRAM_TOKEN" ] && [ -n "$TELEGRAM_CHAT" ]; then
    sed -i -e "s|^TELEGRAM_ENABLED=.*|TELEGRAM_ENABLED=true|" \
           -e "s|^TELEGRAM_BOT_TOKEN=.*|TELEGRAM_BOT_TOKEN=$TELEGRAM_TOKEN|" \
           -e "s|^TELEGRAM_CHAT_ID=.*|TELEGRAM_CHAT_ID=$TELEGRAM_CHAT|" "$DIR/.env"
  fi
  if [ -n "$GEMINI_KEY" ]; then
    sed -i "s|^GEMINI_API_KEY=.*|GEMINI_API_KEY=$GEMINI_KEY|" "$DIR/.env"
  fi
  chmod 600 "$DIR/.env"
fi

log "installing the service"
mkdir -p "$SYSTEMD_DIR" "$BIN_DIR"
cat > "$SYSTEMD_DIR/soc-employee-sm.service" <<UNIT
[Unit]
Description=SOC-EMPLOYEE-SM
Documentation=file://$DIR/README.md
Requires=docker.service
After=docker.service network-online.target
Wants=network-online.target

[Service]
Type=simple
WorkingDirectory=$DIR
ExecStart=/usr/bin/docker compose up
ExecStop=/usr/bin/docker compose down
Restart=always
RestartSec=10
TimeoutStartSec=300
TimeoutStopSec=120

[Install]
WantedBy=multi-user.target
UNIT
sed "s|^DIR=.*|DIR=\"\${SOC_EMPLOYEE_SM_DIR:-$DIR}\"|" soc-employee-sm > "$BIN_DIR/soc-employee-sm"
chmod +x "$BIN_DIR/soc-employee-sm"
systemctl daemon-reload
systemctl enable soc-employee-sm >/dev/null 2>&1 || true

log "building and starting the monitor"
cd "$DIR"
systemctl start soc-employee-sm

log "waiting for the health endpoint"
for _ in $(seq 1 90); do
  if curl -fsS "http://127.0.0.1:$PORT/$CONSOLE_PATH/health" >/dev/null 2>&1; then break; fi
  sleep 2
done
curl -fsS "http://127.0.0.1:$PORT/$CONSOLE_PATH/health" >/dev/null 2>&1 \
  || die "the monitor did not come up; run: journalctl -u soc-employee-sm -n 100"

cat <<SUMMARY

SOC-EMPLOYEE-SM $APP_VERSION is running as the service soc-employee-sm.

  Console       : http://127.0.0.1:$PORT/$CONSOLE_PATH
  Password      : $CONSOLE_PASSWORD
  Admin password: $ADMIN_PASSWORD
  Protecting    : $UPSTREAM
  Alerts        : $([ -n "$TELEGRAM_CHAT" ] && echo "Telegram on, chat $TELEGRAM_CHAT" || echo "Telegram off")
  Analyst team  : $ANALYST
  Install dir   : $DIR

Next: put a domain in front of it with TLS. See deploy/SETUP-VERCEL.md for the
nginx and certbot steps, or point an existing reverse proxy at 127.0.0.1:$PORT.

Day to day
  soc-employee-sm status             what is installed and who can sign in
  soc-employee-sm setup              answer the setup questions again
  soc-employee-sm settings           print every current setting
  soc-employee-sm settings KEY=VALUE change one setting and save it to .env
  soc-employee-sm password           change the console password
  soc-employee-sm path my-console    move the console to /my-console
  soc-employee-sm logs               follow the log
  soc-employee-sm restart            restart the monitor
  systemctl status soc-employee-sm   is the service healthy

The service starts on boot and restarts itself if it stops. To watch the log in a
terminal without systemd, screen works too: screen -S monitor then soc-employee-sm logs.

Save the password somewhere safe; it is stored in $DIR/.env with mode 600.

© 2026 Mohamed Abu Al-Saud Izzat. All rights reserved. @A_Y_TR
SUMMARY

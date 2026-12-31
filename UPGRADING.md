# Upgrading

The monitor is a single service with a SQLite database, so an upgrade is: stop, back up, replace the files, start. The database migrates itself on start-up.

## Procedure

```bash
cd /opt/soc-employee-sm

# 1. back up the data you cannot recreate
sqlite3 data/events.db ".backup data/events-$(date +%F).db"

# 2. take the new version
git pull                      # or: unzip the new release over this folder

# 3. compare settings with the new example, add what is missing
diff -u .env.example .env | less

# 4. rebuild and start
docker compose up -d --build
docker compose logs --tail 50 monitor

# 5. verify
curl -s http://127.0.0.1:8080/_monitor/health
```

Keep `data/`, `.env` and `rules/` between versions; everything else is replaceable.

## Settings version

`SETTINGS_VERSION` in `.env` records which settings surface you are on. When a release adds or renames a setting, the new `.env.example` carries the new number and this file gets a section for it.

Current: **1**. No breaking renames yet.

### 1.1.1: the admin password, and the values the setup asks for

The admin section now asks for `ADMIN_PASSWORD` before it opens, on top of the console sign-in. An installation upgraded from 1.1.0 has no such value, so the section stays closed until you add one:

```bash
soc-employee-sm settings ADMIN_PASSWORD='a long password you will remember'
soc-employee-sm restart
```

or put `ADMIN_PASSWORD=...` in `.env` and restart. At least 12 characters. Nothing else in 1.1.1 needs a value to keep working: `ALERT_MAX_PER_HOUR` defaults to 20, `LOG_RETENTION_DAYS` to 30, `EXEMPT_IPS` to empty and `TIMEZONE` to the server clock, and `RULE_COOLDOWN_SECONDS` keeps whatever your file says. Add the new keys with:

```bash
diff -u .env.example .env
```

If you would rather answer everything again, `soc-employee-sm setup` walks the same questions as a first run and keeps your current answers as the defaults.

If you skip versions, read each section between yours and the new one. Unknown settings are ignored, so an old `.env` keeps working, but new features stay off until you add their settings.

## Rules

Rules are files, so an upgrade that adds rules replaces `rules/`. If you edited the shipped rules, keep your edits in a separate file, for example `rules/local.json`, so upgrades never overwrite them. Files are loaded in name order and duplicate rule ids are rejected at start-up, so keep your ids distinct.

## Rolling back

```bash
docker compose down
git checkout v1.0.0            # or restore the previous folder
cp data/events-2026-12-31.db data/events.db
docker compose up -d --build
```

The database only moves forward: a newer schema is not read by an older release. Restoring the backup is the safe path.

## One process

The counters, cooldowns and caches live in memory. When you change the command line, keep `--workers 1` and raise `--threads` instead. Two workers would halve every per-client count and break brute-force detection.

---

© 2026 Mohamed Abu Al-Saud Izzat. All rights reserved. · @A_Y_TR

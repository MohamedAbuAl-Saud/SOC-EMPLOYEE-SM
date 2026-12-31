# Telegram alerts

The monitor talks to Telegram directly with a bot token; there is no gateway and no third-party service.

## 1. Create the bot

In Telegram, open **@BotFather**, send `/newbot`, pick a name and a username. BotFather answers with a token that looks like `123456789:AA...`.

Keep that token in `.env` only. Never commit it, never paste it into a chat, and use `/revoke` in BotFather if it ever leaks: a leaked token lets anyone send messages as your bot.

## 2. Get your chat id

Send any message to your new bot from your own account, then read the updates:

```bash
curl -s "https://api.telegram.org/bot<TOKEN>/getUpdates" | grep -o '"chat":{"id":[-0-9]*'
```

The number is your chat id. For a group, add the bot to the group, send a message, and use the negative id that appears.

## 3. Configure

```ini
TELEGRAM_ENABLED=true
TELEGRAM_BOT_TOKEN=123456789:AA...
TELEGRAM_CHAT_ID=123456789
ALERT_MIN_SEVERITY=medium
RULE_COOLDOWN_SECONDS=120
DIGEST_TIME=08:00
```

Restart the monitor. The dashboard header shows `AI analysis on` when the Gemini key is set; Telegram has no indicator, so prove it with a real event.

## 4. Verify

```bash
curl -s "http://127.0.0.1:8080/search?q=1%20UNION%20SELECT%20pass%20FROM%20users" > /dev/null
```

Within a second the bot should send an `ATTACK EVENT` message with the rule, the client, the escaped payload and, when a Gemini key is set, three lines of Arabic analysis.

To see the exact text without sending anything:

```bash
python -m soc_employee_sm.preview --database data/events.db --event-id 1
```

## 5. What the alerts look like

- `ATTACK EVENT` for a detection, `ERROR EVENT` for an upstream failure, downtime or a browser report.
- One alert per incident per cooldown window; repeats are counted and reported in the next alert as `+N similar event(s) grouped since the last alert`.
- `AI analysis is off: <reason>` when Gemini is disabled, unkeyed, over quota or timed out. The alert still arrives.
- The daily digest arrives at `DIGEST_TIME` with the day's counts, the most important incidents, what is still open and whether the site was down.

## 6. If nothing arrives

| Check | How |
| --- | --- |
| token valid | `curl -s "https://api.telegram.org/bot<TOKEN>/getMe"` must return `"ok":true` |
| chat started | you must have sent the bot at least one message, or it cannot message you first |
| severity floor | the event's severity must be at or above `ALERT_MIN_SEVERITY` |
| cooldown | a second event in the same incident inside `RULE_COOLDOWN_SECONDS` is grouped, not sent |
| counters | the dashboard shows `alerts sent`, `failed` and `skipped` |

---

© 2026 Mohamed Abu Al-Saud Izzat. All rights reserved. · @A_Y_TR

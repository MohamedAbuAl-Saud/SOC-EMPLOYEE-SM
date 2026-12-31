#!/usr/bin/env bash
set -u
MONITOR="${1:-http://127.0.0.1:8080}"

echo "benign traffic that must never raise an alert"
curl -s -o /dev/null -w '%{http_code}\n' "$MONITOR/"
curl -s -o /dev/null -w '%{http_code}\n' "$MONITOR/search?q=blue%20shirt"
curl -s -o /dev/null -w '%{http_code}\n' "$MONITOR/search?q=O'Brien%20and%20sons"
curl -s -o /dev/null -w '%{http_code}\n' "$MONITOR/search?q=how%20to%20use%20the%20script%20tag"
curl -s -o /dev/null -w '%{http_code}\n' "$MONITOR/search?q=union%20station%20news"
curl -s -o /dev/null -w '%{http_code}\n' "$MONITOR/search?q=a%20guide%20to%20bash%20scripting"
curl -s -o /dev/null -w '%{http_code}\n' "$MONITOR/products/blue-shirt?color=blue&size=m"
curl -s -o /dev/null -w '%{http_code}\n' -d 'user=mohamed&pass=welcome1' "$MONITOR/login"
curl -s -o /dev/null -w '%{http_code}\n' "$MONITOR/blog/how-to-be-a-good-administrator"
curl -s -o /dev/null -w '%{http_code}\n' -A 'Mozilla/5.0 (iPhone; CPU iPhone OS 18_1 like Mac OS X) Safari/605.1' "$MONITOR/"

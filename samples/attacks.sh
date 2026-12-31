#!/usr/bin/env bash
set -u
MONITOR="${1:-http://127.0.0.1:8080}"

echo "SQL injection"
curl -s -o /dev/null -w '%{http_code}\n' "$MONITOR/search?q=1%20UNION%20SELECT%20user,pass%20FROM%20accounts"
curl -s -o /dev/null -w '%{http_code}\n' "$MONITOR/login?user=admin'%20OR%20'1'='1"
curl -s -o /dev/null -w '%{http_code}\n' "$MONITOR/item?id=1;DROP%20TABLE%20users"

echo "cross-site scripting"
curl -s -o /dev/null -w '%{http_code}\n' "$MONITOR/comment?text=%3Cscript%3Ealert(1)%3C%2Fscript%3E"
curl -s -o /dev/null -w '%{http_code}\n' "$MONITOR/comment?text=%3Cimg%20src%3Dx%20onerror%3Dalert(1)%3E"
curl -s -o /dev/null -w '%{http_code}\n' "$MONITOR/comment?text=%253Cscript%253Ealert(1)%253C%252Fscript%253E"

echo "path traversal and file inclusion"
curl -s -o /dev/null -w '%{http_code}\n' "$MONITOR/files?file=../../../../etc/passwd"
curl -s -o /dev/null -w '%{http_code}\n' "$MONITOR/read?file=php://filter/convert.base64-encode/resource=index.php"

echo "command injection"
curl -s -o /dev/null -w '%{http_code}\n' "$MONITOR/ping?host=127.0.0.1;cat%20/etc/passwd"
curl -s -o /dev/null -w '%{http_code}\n' "$MONITOR/dns?name=\$(id)"

echo "scanners and probes"
curl -s -o /dev/null -w '%{http_code}\n' -A 'sqlmap/1.8.2#stable' "$MONITOR/"
curl -s -o /dev/null -w '%{http_code}\n' "$MONITOR/.env"
curl -s -o /dev/null -w '%{http_code}\n' "$MONITOR/wp-login.php"
curl -s -o /dev/null -w '%{http_code}\n' "$MONITOR/phpmyadmin/index.php"
curl -s -o /dev/null -w '%{http_code}\n' "$MONITOR/backup-2026.zip"

echo "malformed requests"
curl -s -o /dev/null -w '%{http_code}\n' "$MONITOR/download?file=invoice.pdf%00.jpg"
curl -s -o /dev/null -w '%{http_code}\n' "$MONITOR/x?next=%0d%0aSet-Cookie:%20admin=1"

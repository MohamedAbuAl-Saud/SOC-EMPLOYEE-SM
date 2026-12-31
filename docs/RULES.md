# Rule reference

Every rule the monitor ships with, what it catches, and how loud it is. Rules live in `rules/*.json`; the format is documented in the README and in each file's `description` fields.

Severity drives alerting (`ALERT_MIN_SEVERITY`) and blocking (`BLOCK_MIN_SEVERITY`). A rule only fires when its pattern matches a request part after decoding, so encoded payloads are caught as well as plain ones.

## Command injection (6 rules)

Shell metacharacters joined to real command names, which is what command injection looks like in a request.

| Rule id | Severity | Catches |
| --- | --- | --- |
| `cmd-separator-command` | critical | A pipe, semicolon or logical operator followed by a command name the server would run. |
| `cmd-subshell` | critical | Command substitution such as $(cat /etc/passwd), which runs inside an existing command line. |
| `cmd-backtick` | critical | The older command substitution form, a backtick pair around a command name. |
| `cmd-shell-invocation` | high | A shell binary started with -c or /c, which runs whatever string follows it. |
| `cmd-destructive` | critical | Commands that destroy data or the machine, sometimes left behind as a payload. |
| `cmd-reverse-shell` | critical | The classic socket-to-shell pattern, a network tool pointed back at an attacker host. |

## Malformed and oversized requests (8 rules)

Structural checks that run before the pattern rules. Each one is a named check in the code.

| Rule id | Severity | Catches |
| --- | --- | --- |
| `malformed-null-byte` | medium | A null byte is used to truncate a filename or to break a filter. |
| `malformed-control-characters` | medium | Raw control bytes in the path, query or body, which no browser sends. |
| `malformed-percent-encoding` | low | A percent sign that does not start a valid escape, often a hand written payload. |
| `malformed-parameter-flood` | low | A query string with more parameters than any form produces, used to exhaust the parser. |
| `malformed-overlong-query` | low | A query string longer than the configured limit. |
| `malformed-header-injection` | high | A carriage return or line feed next to a header name, trying to add a header to the response. |
| `malformed-oversized-body` | medium | A body above MAX_BODY_BYTES, which the proxy refuses to read. |
| `malformed-double-encoded` | high | Payload markers encoded twice, a filter evasion technique. |

## Probe paths (12 rules)

Requests for files and panels that only exist to be attacked. A real visitor never asks for them.

| Rule id | Severity | Catches |
| --- | --- | --- |
| `probe-env-file` | critical | A request for .env, where credentials and keys usually live. |
| `probe-git-directory` | high | A request inside .git, used to rebuild source code from a deployed site. |
| `probe-wordpress-login` | medium | wp-login.php and wp-admin, the entry points of WordPress brute force campaigns. |
| `probe-database-panel` | high | phpMyAdmin, adminer and similar panels, which should never be public. |
| `probe-admin-panel` | medium | Common management consoles and Java or Spring actuator endpoints. |
| `probe-backup-file` | high | Archive and backup extensions requested from the web root. |
| `probe-config-file` | high | Config files requested directly instead of through the application. |
| `probe-credentials` | critical | Cloud and SSH credential files, a direct attempt to steal keys. |
| `probe-vcs-remnants` | medium | svn, hg and bzr metadata left behind by an old deployment. |
| `probe-server-info` | low | Status pages and OS metadata files that leak paths and versions. |
| `probe-cms-enumeration` | low | Requests that list users or versions through the CMS API. |
| `probe-phpunit` | high | Vendor directories that shipped with the application and can be abused remotely. |

## Scanners and attack tools (9 rules)

User agents that name a scanning or exploitation tool. They never belong to a real visitor.

| Rule id | Severity | Catches |
| --- | --- | --- |
| `scanner-sqlmap` | high | The most common SQL injection tool; any hit means someone is testing parameters. |
| `scanner-nikto` | high | A web server scanner that requests hundreds of known problem paths. |
| `scanner-network-mapper` | medium | nmap, masscan and zgrab user agents seen during reconnaissance. |
| `scanner-nuclei` | high | A template scanner that fires thousands of known exploit checks. |
| `scanner-brute-tool` | high | Tools built to guess credentials or to fuzz paths and parameters. |
| `scanner-wordpress` | high | wpscan and similar tools that enumerate WordPress plugins and users. |
| `scanner-commercial` | medium | Acunetix, Nessus, OpenVAS, AppScan and similar products; often an authorised test, worth confirming. |
| `scanner-exploit-kit` | high | Metasploit and other frameworks that send exploit payloads. |
| `scanner-generic-bot` | low | Scripting clients that are almost always an automated probe rather than a browser. |

## SQL injection (9 rules)

Patterns that only appear when an attacker tries to change the SQL statement behind a parameter.

| Rule id | Severity | Catches |
| --- | --- | --- |
| `sqli-union-select` | high | Classic union-based injection that appends a second result set to the original query. |
| `sqli-boolean-quote` | high | A quote followed by OR or AND and a comparison, the shape of an authentication bypass such as ' OR '1'='1. |
| `sqli-or-numeric` | high | OR 1=1 and similar tautologies used to make a WHERE clause always true. |
| `sqli-stacked-statement` | high | A semicolon followed by a destructive statement, which runs a second query on databases that allow stacking. |
| `sqli-comment-terminator` | medium | A quote followed by a SQL comment, used to cut off the rest of the original query. |
| `sqli-time-based` | high | Delay functions used to confirm blind injection by measuring the response time. |
| `sqli-metadata-probe` | high | Names of system catalogs and file functions that attackers use to read schema or files. |
| `sqli-error-extraction` | medium | Functions that turn query results into database errors so the attacker can read data from the response. |
| `sqli-hex-encoded` | medium | Statements rebuilt from hex or CHAR() so that a keyword filter does not see the words. |

## Path traversal and file inclusion (6 rules)

Attempts to walk out of the web root or to make the server load a file from somewhere else.

| Rule id | Severity | Catches |
| --- | --- | --- |
| `traversal-dot-dot` | high | Two dots and a separator, in slash, backslash or percent encoded form. |
| `traversal-unix-target` | high | Well known Unix files that attackers read once traversal works. |
| `traversal-windows-target` | high | Windows paths and files used as traversal proof. |
| `traversal-stream-wrapper` | high | php://, file://, data:// and similar wrappers used for local or remote file inclusion. |
| `traversal-include-parameter` | medium | A parameter named like an include or template switch pointing at a path or a parent directory. |
| `traversal-absolute-read` | medium | A parameter that points straight at a sensitive absolute path. |

## Cross-site scripting (10 rules)

Markup and script fragments that only make sense when the attacker wants the browser to run their code.

| Rule id | Severity | Catches |
| --- | --- | --- |
| `xss-script-tag` | high | A script element anywhere in the request, in any letter case, with or without spaces. |
| `xss-event-handler` | high | An on* attribute that runs JavaScript, such as onerror or onmouseover. |
| `xss-javascript-uri` | high | A javascript: URL, which runs code when a victim follows the link or the browser loads it. |
| `xss-embedded-frame` | medium | iframe, object, embed or frame elements, the usual container for a page the attacker controls. |
| `xss-svg-payload` | high | SVG markup combined with an event attribute, a payload that survives many filters. |
| `xss-media-event` | high | img, body, input, video and similar tags that carry an event attribute. |
| `xss-document-object` | high | Code that reads the cookie jar or writes into the page, the goal of most script injections. |
| `xss-alert-call` | medium | Dialog calls used in proof-of-concept payloads; harmless alone but rare in normal traffic. |
| `xss-escaped-markup` | medium | Script tags written with \u003c or \x3c escapes to slip past filters that only look for a literal angle bracket. |
| `xss-template-injection` | low | Angular and Vue style template expressions, used when the payload is evaluated by the front end instead of the server. |

## Behaviour rules (built into the engine)

These need state or a response, so they are code rather than patterns. Their limits are settings.

| Rule id | Severity | Fires when | Setting |
| --- | --- | --- | --- |
| `brute-force-login` | high | a client posts to a login path more than the threshold inside the window | `BRUTE_FORCE_THRESHOLD`, `BRUTE_FORCE_WINDOW_SECONDS`, `LOGIN_PATHS` |
| `request-flood` | medium | one client sends more requests than the threshold inside the window | `FLOOD_THRESHOLD`, `FLOOD_WINDOW_SECONDS` |
| `notfound-burst` | low | one client collects more 404s than the threshold inside the window | `NOTFOUND_THRESHOLD`, `NOTFOUND_WINDOW_SECONDS` |

## Availability rules

| Rule id | Kind | Severity | Fires when |
| --- | --- | --- | --- |
| `upstream-5xx` | error | high | the proxied application answers 5xx; grouped per path |
| `upstream-timeout` | error | critical | the application does not answer within `PROXY_TIMEOUT_SECONDS`; the visitor gets a clean 504 |
| `upstream-unreachable` | error | critical | the connection to the application is refused or fails; the visitor gets a clean 502 |
| `site-down` | error | critical | the background health check fails `HEALTH_FAILURE_THRESHOLD` times in a row |
| `site-recovered` | error | low | the site answers again after being down |
| `client-error` | error | medium | a visitor's browser reported a JavaScript error through the snippet |
| `client-5xx` | error | high | a visitor's browser reported a failed request with a 5xx status |

## What the rules deliberately ignore

Each of these appears in the test suite as a must-not-alert case:

- an apostrophe in normal text (`O'Brien and sons`)
- the words `union`, `select`, `script`, `bash`, `admin` used as ordinary words
- dotted filenames (`report.final.pdf`) and version numbers
- a search query with semicolons between words
- an ordinary Chrome, Safari or Firefox user agent
- a GET to a normal page, even when the path is long

© 2026 Mohamed Abu Al-Saud Izzat. All rights reserved. · @A_Y_TR

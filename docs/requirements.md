# Requirements

Everything below is checked by the installer before it changes anything, and the same facts are shown in the console under Admin, System status.

## The server

| | Minimum | Recommended |
| --- | --- | --- |
| Operating system | Debian 11, Ubuntu 20.04, RHEL 8, Alma 8, Rocky 8, Fedora 38 | Debian 12, Ubuntu 22.04 or 24.04, RHEL 9, Alma 9, Rocky 9 |
| Architecture | x86_64 or arm64 | x86_64 |
| Memory | 512 MB | 1 GB |
| Disk | 1 GB free | 2 GB free, more for a long event history |
| Python | 3.10 | 3.12 |
| Package manager | apt, dnf, yum or zypper | apt or dnf |
| Init | systemd | systemd |
| Network | outbound HTTPS for Telegram and Gemini, inbound on the console port | a domain with TLS in front |

The installer picks the package manager it finds, so Debian and Ubuntu use apt, the RHEL family uses dnf or yum, and SUSE uses zypper. On a system it does not recognise it stops with a clear message instead of guessing.

## Root

Root is needed for two things only: the installer, which installs Docker and writes the systemd unit, and raw packet capture, which needs raw sockets. The monitor itself runs as an unprivileged user inside the container.

## Ports

| Port | Who needs it |
| --- | --- |
| 8080 | the monitor itself, bound to localhost unless you change it |
| 80 and 443 | the reverse proxy that puts TLS in front of the console |
| 22 | SSH, if you want to use the terminal interface |

## Log sources, all optional

| Source | What you need | Default |
| --- | --- | --- |
| nginx, Apache, Caddy or any combined-format access log | read access to the files, usually a read-only mount | off |
| Linux auth and syslog | read access to `/var/log/auth.log` or `/var/log/secure` and `/var/log/syslog` | off |
| Windows Event Log | a JSON-lines export of the security log on this Linux server, see [windows-events.md](windows-events.md) | off |
| Raw packet capture | root or `CAP_NET_RAW`, Linux only | off |

Nothing breaks when a source is off or missing: the console shows it as off, or as missing with the path it looked for.

## Windows

The monitor runs on the Linux server. Windows machines do not run it: they forward their events to it, either by writing the export to a share the server reads or by copying the file on a schedule. The setup is in [windows-events.md](windows-events.md).

## The console

Any current browser on a desktop or a phone. The console is plain HTML and CSS with one small script on the rule editor page, so it needs no JavaScript framework and no special fonts.

## Optional services

| Service | Needed for | Without it |
| --- | --- | --- |
| Telegram bot | alerts and the daily digest | everything else works, the console shows the alerts instead |
| Gemini API key | the AI analysis of an incident | the rule-based analyst findings still run |
| A domain with TLS | reaching the console from outside the server | the console is reachable on the server's port |

© 2026 Mohamed Abu Al-Saud Izzat. All rights reserved. @A_Y_TR

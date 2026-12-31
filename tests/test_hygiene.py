# SOC-EMPLOYEE-SM
# © 2026 Mohamed Abu Al-Saud Izzat. All rights reserved. @A_Y_TR
"""Guards against a demo, a test or a shipped example pointing at a real website.

The monitor proxies to whatever UPSTREAM_URL says, and its health checker fetches
that address on start-up and every interval after it. A demo instance that names a
real site therefore sends real requests to somebody else's server. These tests keep
that from happening by accident.
"""
import pathlib
import re

ROOT = pathlib.Path(__file__).resolve().parents[1]

# Documents whose subject is a real deployment, so they may name one.
ALLOWED_REAL_ADDRESS = {"deploy/SETUP-VERCEL.md"}

# Hosts a demo, a test or a shipped example may name.
PLACEHOLDERS = ("127.0.0.1", "localhost", "0.0.0.0", "::1", "example.com", ".example")

# Only configuration, examples and scripts, never the service code where the name is a key.
SCAN = (
    [".env.example", "docker-compose.yml", "install.sh"]
    + [str(path.relative_to(ROOT)) for path in sorted((ROOT / "samples").glob("*")) if path.is_file()]
    + [str(path.relative_to(ROOT)) for path in sorted((ROOT / "tests").glob("*.py"))]
    + [str(path.relative_to(ROOT)) for path in sorted((ROOT / "deploy").glob("*")) if path.suffix in (".yml", ".yaml", ".md", ".conf")]
    + [str(path.relative_to(ROOT)) for path in sorted((ROOT / "docs").glob("integrations/*.md"))]
)

UPSTREAM = re.compile(r"(?im)^\s*(?:-\s*)?UPSTREAM_URL\s*[:=]\s*[\"']?(https?://[^\s\"'#]+)")

# Built in two pieces so this file does not match its own check.
PERSONAL_MARKER = "vercel" + ".app"


def _read(relative):
    path = ROOT / relative
    if not path.is_file():
        return ""
    try:
        return path.read_text(encoding="utf-8")
    except (UnicodeDecodeError, OSError):
        return ""


def test_no_shipped_configuration_points_the_upstream_at_a_real_site():
    offenders = []
    for relative in SCAN:
        for value in UPSTREAM.findall(_read(relative)):
            host = value.split("//", 1)[-1].split("/")[0].split(":")[0]
            if "." not in host:
                continue  # a compose service name such as app:3000
            if not any(marker in host for marker in PLACEHOLDERS):
                offenders.append("%s -> %s" % (relative, value))
    assert not offenders, "these point the upstream at a real site: %s" % ", ".join(offenders)


def test_no_shipped_file_carries_a_personal_deployment_address():
    offenders = []
    for relative in SCAN:
        if relative in ALLOWED_REAL_ADDRESS:
            continue
        if PERSONAL_MARKER in _read(relative):
            offenders.append(relative)
    assert not offenders, "personal deployment addresses found in: %s" % ", ".join(offenders)


def test_the_sample_traffic_scripts_use_a_local_monitor():
    for name in ("attacks.sh", "benign.sh"):
        text = _read("samples/" + name)
        assert "127.0.0.1" in text or "localhost" in text, name
        for line in text.splitlines():
            if line.lstrip().startswith("#"):
                continue
            assert "https://" not in line, "%s sends traffic to %s" % (name, line.strip())

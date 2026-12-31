# SOC-EMPLOYEE-SM
# © 2026 Mohamed Abu Al-Saud Izzat. All rights reserved. @A_Y_TR
import os
import platform
import shutil
import sys
from pathlib import Path

MIN_PYTHON = (3, 10)
MIN_MEMORY_MB = 512
MIN_DISK_MB = 1024
MIN_DOCKER_MB = 2048


def facts():
    memory_mb = 0
    try:
        for line in Path("/proc/meminfo").read_text().splitlines():
            if line.startswith("MemTotal:"):
                memory_mb = int(line.split()[1]) // 1024
                break
    except (OSError, ValueError, IndexError):
        memory_mb = 0
    disk_mb = 0
    try:
        usage = shutil.disk_usage(str(Path.cwd()))
        disk_mb = int(usage.free / (1024 * 1024))
    except OSError:
        disk_mb = 0
    return {
        "python": "%d.%d" % (sys.version_info.major, sys.version_info.minor),
        "python_ok": sys.version_info[:2] >= MIN_PYTHON,
        "arch": platform.machine() or "unknown",
        "system": platform.system(),
        "memory_mb": memory_mb,
        "disk_mb": disk_mb,
    }


def _disk_text(disk_mb):
    if disk_mb >= 1024 * 1024:
        return "more than 1 TB free"
    if disk_mb >= 10240:
        return "%.1f GB free" % (disk_mb / 1024)
    return "%d MB free" % disk_mb


def checks(capture_available=None, log_paths=None, windows_path=None):
    data = facts()
    rows = []

    def add(name, status, detail):
        rows.append({"name": name, "status": status, "detail": detail})

    add(
        "Python %d.%d or newer" % MIN_PYTHON,
        "ok" if data["python_ok"] else "fail",
        "running Python %s" % data["python"],
    )
    add(
        "Linux on x86_64 or arm64",
        "ok" if data["system"] == "Linux" and data["arch"] in ("x86_64", "aarch64", "arm64") else "warn",
        "%s on %s" % (data["system"], data["arch"]),
    )
    add(
        "Memory: %d MB minimum, 1024 MB recommended" % MIN_MEMORY_MB,
        "ok" if data["memory_mb"] >= 1024 else ("warn" if data["memory_mb"] >= MIN_MEMORY_MB else "fail"),
        "%d MB detected" % data["memory_mb"],
    )
    add(
        "Disk: %d MB minimum, 2048 MB recommended" % MIN_DISK_MB,
        "ok" if data["disk_mb"] >= MIN_DOCKER_MB else ("warn" if data["disk_mb"] >= MIN_DISK_MB else "fail"),
        _disk_text(data["disk_mb"]),
    )
    if capture_available is not None:
        add(
            "Raw packet capture (optional)",
            "ok" if capture_available else "warn",
            "available" if capture_available else "needs root or CAP_NET_RAW; everything else works without it",
        )
    if log_paths is not None:
        present = [path for path in log_paths if path and Path(path).is_file()]
        add(
            "Log sources (optional)",
            "ok" if present else "warn",
            "%d of %d configured files found" % (len(present), len(log_paths)),
        )
    if windows_path is not None:
        add(
            "Windows Event Log export (optional)",
            "ok" if windows_path and Path(windows_path).is_file() else "warn",
            windows_path or "no path set; Windows machines forward their events to this Linux server",
        )
    add(
        "Root",
        "ok",
        "needed only for the installer and for raw packet capture; the monitor itself runs as an unprivileged user",
    )
    add(
        "Ports",
        "ok",
        "8080 for the monitor, 80 and 443 for the reverse proxy in front of it",
    )
    return rows


def summary(rows):
    if any(row["status"] == "fail" for row in rows):
        return "fail"
    if any(row["status"] == "warn" for row in rows):
        return "warn"
    return "ok"


def package_manager():
    for name in ("apt-get", "dnf", "yum", "zypper", "apk"):
        if shutil.which(name):
            return name
    return ""


def in_container():
    return Path("/.dockerenv").exists() or os.environ.get("SOC_EMPLOYEE_SM_IN_DOCKER") == "1"

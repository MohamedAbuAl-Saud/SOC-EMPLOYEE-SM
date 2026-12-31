# SOC-EMPLOYEE-SM
# © 2026 Mohamed Abu Al-Saud Izzat. All rights reserved. @A_Y_TR
import ipaddress

from flask import request

from .payload import RequestParts, flatten_headers


def _is_local_peer():
    try:
        return ipaddress.ip_address(request.remote_addr or "").is_loopback or ipaddress.ip_address(request.remote_addr or "").is_private
    except ValueError:
        return False


def client_ip(settings):
    if settings.trust_proxy_headers and _is_local_peer():
        forwarded = request.headers.get("X-Forwarded-For")
        if forwarded:
            return forwarded.split(",")[0].strip()
        real = request.headers.get("X-Real-IP")
        if real:
            return real.strip()
    return request.remote_addr or "unknown"


def build_parts(settings, ip):
    body = ""
    if request.method in ("POST", "PUT", "PATCH", "DELETE"):
        body = request.get_data(cache=True).decode("utf-8", "replace")
    return RequestParts(
        method=request.method,
        path=request.path,
        query=request.query_string.decode("utf-8", "replace"),
        body=body,
        cookie=request.headers.get("Cookie", ""),
        user_agent=request.headers.get("User-Agent", ""),
        header=flatten_headers(request.headers.items()),
        content_length=request.content_length or 0,
        client_ip=ip,
    )


def is_dashboard(settings, path):
    prefix = settings.dashboard_path
    return path == prefix or path.startswith(prefix + "/")

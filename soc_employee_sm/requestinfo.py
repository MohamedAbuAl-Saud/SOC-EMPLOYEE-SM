# SOC-EMPLOYEE-SM
# © 2026 Mohamed Abu Al-Saud Izzat. All rights reserved. @A_Y_TR
import ipaddress

from flask import request

from .payload import RequestParts, flatten_headers


LOCAL_NETWORKS = tuple(
    ipaddress.ip_network(value)
    for value in ("127.0.0.0/8", "10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "169.254.0.0/16", "::1/128", "fc00::/7", "fe80::/10")
)


def _is_local_peer():
    try:
        address = ipaddress.ip_address(request.remote_addr or "")
    except ValueError:
        return False
    for network in LOCAL_NETWORKS:
        if address.version == network.version and address in network:
            return True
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

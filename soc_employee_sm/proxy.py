# SOC-EMPLOYEE-SM
# © 2026 Mohamed Abu Al-Saud Izzat. All rights reserved. @A_Y_TR
import requests
from flask import Response, stream_with_context
from requests.adapters import HTTPAdapter

HOP_BY_HOP = {
    "connection",
    "keep-alive",
    "proxy-authenticate",
    "proxy-authorization",
    "proxy-connection",
    "te",
    "trailers",
    "transfer-encoding",
    "upgrade",
}
SKIP_REQUEST_HEADERS = HOP_BY_HOP | {"host", "content-length"}


class UpstreamFailure(Exception):
    def __init__(self, kind, detail, status):
        super().__init__(detail)
        self.kind = kind
        self.detail = detail
        self.status = status


class Proxy:
    def __init__(self, settings):
        self.settings = settings
        self.session = requests.Session()
        adapter = HTTPAdapter(pool_connections=32, pool_maxsize=64, max_retries=0)
        self.session.mount("http://", adapter)
        self.session.mount("https://", adapter)

    def target_url(self, parts):
        url = self.settings.upstream_url + parts.path
        if parts.query:
            url = url + "?" + parts.query
        return url

    def build_headers(self, parts, incoming):
        headers = {name: value for name, value in incoming.items() if name.lower() not in SKIP_REQUEST_HEADERS}
        forwarded = incoming.get("X-Forwarded-For")
        headers["X-Forwarded-For"] = "%s, %s" % (forwarded, parts.client_ip) if forwarded else parts.client_ip
        headers["X-Forwarded-Proto"] = incoming.get("X-Forwarded-Proto", "http")
        headers["X-Forwarded-Host"] = incoming.get("Host", "")
        headers["X-Real-IP"] = parts.client_ip
        headers["Accept-Encoding"] = incoming.get("Accept-Encoding", "identity")
        return headers

    def forward(self, parts, incoming_headers, body):
        try:
            return self.session.request(
                method=parts.method,
                url=self.target_url(parts),
                headers=self.build_headers(parts, incoming_headers),
                data=body if body else None,
                stream=True,
                allow_redirects=False,
                timeout=self.settings.proxy_timeout,
            )
        except requests.Timeout:
            raise UpstreamFailure("timeout", "upstream did not answer within %.0f seconds" % self.settings.proxy_timeout, 504)
        except requests.ConnectionError as error:
            raise UpstreamFailure("unreachable", "upstream connection failed: %s" % _short(error), 502)
        except requests.RequestException as error:
            raise UpstreamFailure("error", "upstream request failed: %s" % _short(error), 502)

    def build_response(self, upstream):
        headers = [(name, value) for name, value in upstream.raw.headers.items() if name.lower() not in HOP_BY_HOP]
        cookies = upstream.raw.headers.getlist("Set-Cookie")
        response = Response(stream_with_context(self._stream(upstream)), status=upstream.status_code)
        for name, value in headers:
            if name.lower() == "set-cookie":
                continue
            response.headers[name] = value
        for cookie in cookies:
            response.headers.add("Set-Cookie", cookie)
        return response

    def _stream(self, upstream):
        try:
            upstream.raw.decode_content = False
            while True:
                chunk = upstream.raw.read(16384)
                if not chunk:
                    break
                yield chunk
        finally:
            upstream.close()

    def close(self):
        self.session.close()


def _short(error):
    text = str(error)
    return text[:160] if text else error.__class__.__name__

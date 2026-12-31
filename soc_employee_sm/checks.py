# SOC-EMPLOYEE-SM
# © 2026 Mohamed Abu Al-Saud Izzat. All rights reserved. @A_Y_TR
import re
from urllib.parse import unquote_plus

_INVALID_PERCENT = re.compile(r"%(?![0-9a-fA-F]{2})")
_HEADER_INJECTION = re.compile(r"(%0d|%0a|\r|\n).{0,40}(set-cookie|content-length|location|http/)", re.IGNORECASE)


def null_byte(parts, settings):
    for target in ("path", "query", "body", "cookie"):
        for value in parts.values(target):
            if "\x00" in value or "%00" in value.lower():
                return "%s contains a null byte" % target
    return None


def control_characters(parts, settings):
    for target in ("path", "query", "body"):
        for value in parts.values(target):
            if re.search(r"[\x01-\x08\x0b\x0c\x0e-\x1f]", value):
                return "%s contains control characters" % target
    return None


def invalid_percent_encoding(parts, settings):
    for target in ("path", "query"):
        for value in parts.values(target):
            if _INVALID_PERCENT.search(value):
                return "%s has malformed percent encoding" % target
    return None


def too_many_parameters(parts, settings):
    if not parts.query:
        return None
    count = len([pair for pair in parts.query.split("&") if pair])
    if count > settings.max_params:
        return "query string carries %d parameters (limit %d)" % (count, settings.max_params)
    return None


def overlong_query(parts, settings):
    if len(parts.query) > settings.max_query_length:
        return "query string is %d bytes (limit %d)" % (len(parts.query), settings.max_query_length)
    return None


def header_injection(parts, settings):
    if _HEADER_INJECTION.search(parts.query) or _HEADER_INJECTION.search(unquote_plus(parts.query)):
        return "query string tries to inject a response header"
    if _HEADER_INJECTION.search(parts.body):
        return "body tries to inject a response header"
    return None


def oversized_body(parts, settings):
    if parts.content_length > settings.max_body_bytes:
        return "request body declares %d bytes (limit %d)" % (parts.content_length, settings.max_body_bytes)
    if len(parts.body.encode("utf-8", "ignore")) > settings.max_body_bytes:
        return "request body is larger than %d bytes" % settings.max_body_bytes
    return None


def double_encoded_payload(parts, settings):
    markers = ("%253cscript", "%252e%252e%252f", "%2527", "%253c", "%2522", "&#x3c;", "&lt;script")
    for target in ("path", "query", "body"):
        for value in parts.values(target):
            lowered = value.lower()
            if any(marker in lowered for marker in markers):
                return "%s carries a double-encoded payload" % target
    return None


CHECKS = {
    "null_byte": null_byte,
    "control_characters": control_characters,
    "invalid_percent_encoding": invalid_percent_encoding,
    "too_many_parameters": too_many_parameters,
    "overlong_query": overlong_query,
    "header_injection": header_injection,
    "oversized_body": oversized_body,
    "double_encoded_payload": double_encoded_payload,
}


def run(name, parts, settings):
    return CHECKS[name](parts, settings)

# SOC-EMPLOYEE-SM
# © 2026 Mohamed Abu Al-Saud Izzat. All rights reserved. @A_Y_TR
from conftest import build_parts, hits


def test_null_byte(detector):
    assert "malformed-null-byte" in hits(detector, build_parts(path="/download", query="file=invoice.pdf%00.jpg"))


def test_control_characters(detector):
    assert "malformed-control-characters" in hits(detector, build_parts(path="/x", query="q=a\x01b"))


def test_invalid_percent_encoding(detector):
    assert "malformed-percent-encoding" in hits(detector, build_parts(path="/x", query="q=100%"))


def test_parameter_flood(detector, settings):
    query = "&".join("p%d=%d" % (index, index) for index in range(settings.max_params + 5))
    assert "malformed-parameter-flood" in hits(detector, build_parts(path="/x", query=query))


def test_overlong_query(detector, settings):
    query = "q=" + "a" * (settings.max_query_length + 10)
    assert "malformed-overlong-query" in hits(detector, build_parts(path="/x", query=query))


def test_header_injection(detector):
    assert "malformed-header-injection" in hits(detector, build_parts(path="/x", query="next=%0d%0aSet-Cookie:%20admin=1"))


def test_oversized_body(detector, settings):
    body = "a" * (settings.max_body_bytes + 1)
    assert "malformed-oversized-body" in hits(detector, build_parts(path="/upload", method="POST", body=body))


def test_double_encoded_payload(detector):
    assert "malformed-double-encoded" in hits(detector, build_parts(path="/x", query="q=%2527%2520or%25201%253D1"))


def test_clean_request_passes(detector):
    assert hits(detector, build_parts(path="/products", query="color=blue&size=m")) == set()

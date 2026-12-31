# SOC-EMPLOYEE-SM
# © 2026 Mohamed Abu Al-Saud Izzat. All rights reserved. @A_Y_TR
from conftest import build_parts, hits


def test_script_tag(detector):
    assert "xss-script-tag" in hits(detector, build_parts(path="/comment", query="text=<script>alert(1)</script>"))


def test_script_tag_with_spaces(detector):
    assert "xss-script-tag" in hits(detector, build_parts(path="/comment", query="text=<%20script%20src=//evil.example/x.js>"))


def test_event_handler(detector):
    assert "xss-event-handler" in hits(detector, build_parts(path="/comment", query='text=<img src=x onerror=alert(1)>'))


def test_javascript_uri(detector):
    assert "xss-javascript-uri" in hits(detector, build_parts(path="/go", query="to=javascript:alert(document.cookie)"))


def test_embedded_frame(detector):
    assert "xss-embedded-frame" in hits(detector, build_parts(path="/comment", body="<iframe src=//evil.example></iframe>", method="POST"))


def test_svg_payload(detector):
    assert "xss-svg-payload" in hits(detector, build_parts(path="/comment", query='<svg/onload=alert(1)>'))


def test_media_event(detector):
    assert "xss-media-event" in hits(detector, build_parts(path="/comment", query='<video><source onerror=alert(1)>'))


def test_document_cookie(detector):
    assert "xss-document-object" in hits(detector, build_parts(path="/comment", query="text=<script>document.cookie</script>"))


def test_alert_call(detector):
    assert "xss-alert-call" in hits(detector, build_parts(path="/comment", query="text=<script>alert(1)</script>"))


def test_unicode_escaped_markup(detector):
    assert "xss-escaped-markup" in hits(detector, build_parts(path="/comment", query="text=\\u003cscript\\u003ealert(1)"))


def test_template_injection(detector):
    assert "xss-template-injection" in hits(detector, build_parts(path="/comment", query="text={{constructor.constructor('alert(1)')()}}"))


def test_encoded_payload_is_detected(detector):
    assert "xss-script-tag" in hits(detector, build_parts(path="/comment", query="text=%3Cscript%3Ealert(1)%3C%2Fscript%3E"))


def test_double_encoded_payload_is_detected(detector):
    found = hits(detector, build_parts(path="/comment", query="text=%253Cscript%253Ealert(1)%253C%252Fscript%253E"))
    assert "malformed-double-encoded" in found
    assert "xss-script-tag" in found


def test_benign_html_text_is_not_flagged(detector):
    assert hits(detector, build_parts(path="/blog", query="q=how%20to%20use%20the%20script%20tag")) == set()


def test_benign_alert_word_is_not_flagged(detector):
    assert hits(detector, build_parts(path="/news", query="q=fire%20alert%20issued%20today")) == set()

import struct

import pytest

from soc_employee_sm.app import create_app
from soc_employee_sm.config import Settings
from soc_employee_sm.notifier import FakeTransport
from soc_employee_sm.packets import PacketWatcher, decode_frame, hexdump, http_from_payload
from soc_employee_sm.storage import Store
from conftest import ROOT


def tcp_frame(payload, src="198.51.100.23", dst="192.0.2.10", sport=40000, dport=80):
    ethernet = b"\xaa\xbb\xcc\xdd\xee\xff" + b"\x11\x22\x33\x44\x55\x66" + struct.pack("!H", 0x0800)
    ip_header = struct.pack("!BBHHHBBH4s4s", 0x45, 0, 20 + 20 + len(payload), 0, 0, 64, 6, 0, bytes(map(int, src.split("."))), bytes(map(int, dst.split("."))))
    tcp_header = struct.pack("!HHIIBBHHH", sport, dport, 0, 0, 5 << 4, 0x18, 65535, 0, 0)
    return ethernet + ip_header + tcp_header + payload


GET = b"GET /admin?id=1%27+UNION+SELECT+1 HTTP/1.1\r\nHost: site.example\r\nUser-Agent: sqlmap/1.8\r\nAccept: */*\r\n\r\n"


def test_http_request_is_parsed_from_the_payload():
    parsed = http_from_payload(GET)
    assert parsed["method"] == "GET"
    assert parsed["path"] == "/admin"
    assert parsed["query"].startswith("id=1%27")
    assert parsed["headers"]["host"] == "site.example"
    assert "User-Agent: sqlmap" in parsed["header_text"]


def test_a_payload_that_is_not_http_is_ignored():
    assert http_from_payload(b"\x16\x03\x01\x00\x95") is None
    assert http_from_payload(b"") is None


def test_a_frame_is_decoded_down_to_the_tcp_payload():
    decoded = decode_frame(tcp_frame(GET))
    assert decoded["src"] == "198.51.100.23"
    assert decoded["dst"] == "192.0.2.10"
    assert decoded["payload"].startswith(b"GET /admin")


def test_short_or_non_ip_frames_are_ignored():
    assert decode_frame(b"\x00" * 10) is None
    arp = b"\xff" * 12 + struct.pack("!H", 0x0806) + b"\x00" * 40
    assert decode_frame(arp) is None


def test_hexdump_keeps_a_short_evidence_string():
    text = hexdump(GET)
    assert text.startswith("47455420")
    assert len(text) <= 512


@pytest.fixture
def app(tmp_path):
    settings = Settings(
        database_path=str(tmp_path / "events.db"),
        rules_dir=str(ROOT / "rules"),
        dashboard_password="test-password",
        secret_key="test-secret",
        ai_enabled=False,
        geoip_enabled=False,
        digest_enabled=False,
        upstream_url="http://127.0.0.1:9",
    )
    store = Store(settings.database_path)
    application = create_app(settings, store=store, transport=FakeTransport())
    application.config["TESTING"] = True
    return application, store


def test_capture_is_off_by_default_and_says_so(app):
    application, _ = app
    watcher = application.extensions["soc_employee_sm"].packets
    state = watcher.state()
    assert state["enabled"] is False
    assert state["running"] is False
    assert watcher.start() is None


def test_capture_reports_why_it_cannot_run_when_not_root(app, tmp_path):
    settings = Settings(
        database_path=str(tmp_path / "e.db"),
        rules_dir=str(ROOT / "rules"),
        packet_capture_enabled=True,
        ai_enabled=False,
        geoip_enabled=False,
        digest_enabled=False,
    )
    watcher = PacketWatcher(settings)
    ok, reason = watcher.available()
    if not ok:
        assert reason
        assert watcher.start() is None
        assert watcher.state()["reason"]


def test_a_packet_becomes_an_incident_with_its_evidence(app):
    application, store = app
    context = application.extensions["soc_employee_sm"]
    with application.app_context():
        context.packets.handle(tcp_frame(GET))
    events, total = store.search(hours=24)
    assert total >= 1
    event = events[0]
    assert event["ip"] == "198.51.100.23"
    assert event["source"] == "packet"
    assert event["packet"].startswith("47455420")
    assert event["path"] == "/admin"
    assert store.incidents(state="all")[1] >= 1


def test_a_clean_packet_creates_nothing(app):
    application, store = app
    context = application.extensions["soc_employee_sm"]
    clean = b"GET /about HTTP/1.1\r\nHost: site.example\r\nUser-Agent: Mozilla/5.0\r\n\r\n"
    with application.app_context():
        context.packets.handle(tcp_frame(clean))
    assert store.search(hours=24)[1] == 0

# SOC-EMPLOYEE-SM
# © 2026 Mohamed Abu Al-Saud Izzat. All rights reserved. @A_Y_TR
import binascii
import socket
import struct
import threading
import time

from .detector import Match
from .events import attack_event
from .payload import RequestParts

ETH_P_ALL = 0x0003
IPV4 = 0x0800
TCP = 6
HTTP_METHODS = (b"GET ", b"POST ", b"PUT ", b"PATCH ", b"DELETE ", b"HEAD ", b"OPTIONS ")


def http_from_payload(data):
    if not data or not data.startswith(HTTP_METHODS):
        return None
    head, _, body = data.partition(b"\r\n\r\n")
    lines = head.split(b"\r\n")
    try:
        method, target, _version = lines[0].decode("latin-1").split(" ", 2)
    except ValueError:
        return None
    headers = {}
    for line in lines[1:]:
        if b":" not in line:
            continue
        key, _, value = line.partition(b":")
        headers[key.decode("latin-1").strip().lower()] = value.decode("latin-1").strip()
    path, _, query = target.partition("?")
    return {
        "method": method,
        "path": path or "/",
        "query": query,
        "headers": headers,
        "header_text": "\r\n".join(line.decode("latin-1") for line in lines[1:]),
        "body": body.decode("latin-1", "replace")[:4000],
        "host": headers.get("host", ""),
    }


def decode_frame(frame):
    if len(frame) < 34:
        return None
    ethertype = struct.unpack("!H", frame[12:14])[0]
    offset = 14
    if ethertype == 0x8100 and len(frame) >= 18:
        ethertype = struct.unpack("!H", frame[16:18])[0]
        offset = 18
    if ethertype != IPV4:
        return None
    header = frame[offset:]
    if len(header) < 20:
        return None
    version = header[0] >> 4
    if version != 4:
        return None
    ihl = (header[0] & 0x0F) * 4
    if len(header) < ihl + 20:
        return None
    protocol = header[9]
    if protocol != TCP:
        return None
    source = socket.inet_ntoa(header[12:16])
    destination = socket.inet_ntoa(header[16:20])
    tcp = header[ihl:]
    offset_bits = (tcp[12] >> 4) * 4
    if len(tcp) < offset_bits:
        return None
    payload = tcp[offset_bits:]
    return {"src": source, "dst": destination, "sport": struct.unpack("!H", tcp[0:2])[0], "payload": payload}


def hexdump(data, limit=256):
    return binascii.hexlify(data[:limit]).decode("ascii")


class PacketWatcher:
    def __init__(self, settings, context=None, clock=time.time):
        self.settings = settings
        self.context = context
        self.clock = clock
        self._thread = None
        self._stop = threading.Event()
        self._socket = None
        self.packets = 0
        self.requests = 0
        self.events = 0
        self.last_seen = ""
        self.reason = ""
        self.running = False

    def refresh(self, settings):
        self.settings = settings

    def available(self):
        try:
            probe = socket.socket(socket.AF_PACKET, socket.SOCK_RAW, socket.htons(ETH_P_ALL))
            probe.close()
            return True, ""
        except PermissionError:
            return False, "packet capture needs root or the CAP_NET_RAW capability"
        except AttributeError:
            return False, "this platform has no raw packet sockets, so capture runs on Linux only"
        except OSError as problem:
            return False, str(problem)

    def start(self):
        if not getattr(self.settings, "packet_capture_enabled", False):
            self.reason = "off"
            return None
        ok, reason = self.available()
        if not ok:
            self.reason = reason
            return None
        try:
            self._socket = socket.socket(socket.AF_PACKET, socket.SOCK_RAW, socket.htons(ETH_P_ALL))
            interface = getattr(self.settings, "packet_interface", "")
            if interface:
                self._socket.bind((interface, 0))
            self._socket.settimeout(1.0)
        except (PermissionError, OSError) as problem:
            self.reason = str(problem)
            self._socket = None
            return None
        self._stop.clear()
        self._thread = threading.Thread(target=self._loop, name="packets", daemon=True)
        self._thread.start()
        self.running = True
        self.reason = ""
        return self._thread

    def stop(self):
        self._stop.set()
        if self._socket is not None:
            try:
                self._socket.close()
            except OSError:
                pass
        if self._thread:
            self._thread.join(timeout=5)
        self.running = False

    def state(self):
        ok, reason = self.available()
        return {
            "enabled": bool(getattr(self.settings, "packet_capture_enabled", False)),
            "running": self.running,
            "available": ok,
            "reason": self.reason or ("" if ok else reason),
            "packets": self.packets,
            "requests": self.requests,
            "events": self.events,
            "last_seen": self.last_seen,
            "interface": getattr(self.settings, "packet_interface", "") or "any",
            "filter": getattr(self.settings, "packet_filter", ""),
        }

    def _loop(self):
        limit = max(1, int(getattr(self.settings, "packet_max_per_second", 200)))
        window_start = self.clock()
        seen = 0
        while not self._stop.is_set():
            try:
                frame = self._socket.recv(65535)
            except socket.timeout:
                continue
            except OSError:
                break
            now = self.clock()
            if now - window_start >= 1:
                window_start = now
                seen = 0
            if seen >= limit:
                continue
            seen += 1
            self.packets += 1
            self.handle(frame)

    def handle(self, frame):
        decoded = decode_frame(frame)
        if not decoded:
            return None
        parsed = http_from_payload(decoded["payload"])
        if not parsed:
            return None
        self.requests += 1
        self.last_seen = time.strftime("%Y-%m-%d %H:%M:%S", time.gmtime(self.clock()))
        parts = RequestParts(
            method=parsed["method"],
            path=parsed["path"],
            query=parsed["query"],
            body=parsed["body"],
            cookie=parsed["headers"].get("cookie", ""),
            user_agent=parsed["headers"].get("user-agent", ""),
            header=parsed["header_text"],
            content_length=len(parsed["body"]),
            client_ip=decoded["src"],
        )
        if self.context is None:
            return parts
        matches = self.context.detector.inspect(parts)
        for match in matches:
            enriched = Match(match.rule_id, match.rule_name, match.category, match.severity, match.target, match.snippet)
            event = attack_event(enriched, parts, "logged")
            event = type(event)(**{**event.__dict__, "packet": hexdump(decoded["payload"]), "source": "packet"})
            from .pipeline import record

            record(self.context, event)
            self.events += 1
        return parts

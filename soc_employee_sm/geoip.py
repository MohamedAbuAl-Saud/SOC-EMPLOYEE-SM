# SOC-EMPLOYEE-SM
# © 2026 Mohamed Abu Al-Saud Izzat. All rights reserved. @A_Y_TR
import ipaddress
import queue
import threading
import time

import requests

FIELDS = "status,message,country,countryCode"


class Resolver:
    def __init__(self, settings, store, fetcher=None, clock=time.time):
        self.settings = settings
        self.store = store
        self.fetcher = fetcher or self._http_fetch
        self.clock = clock
        self._queue = queue.Queue(maxsize=2000)
        self._seen = set()
        self._lock = threading.Lock()
        self._thread = None
        self._stop = threading.Event()

    def _http_fetch(self, ip):
        response = requests.get(
            "http://ip-api.com/json/%s" % ip,
            params={"fields": FIELDS},
            timeout=self.settings.geoip_timeout_seconds,
        )
        payload = response.json()
        if payload.get("status") != "success":
            return "", ""
        return payload.get("country", ""), payload.get("countryCode", "")

    def classify(self, ip):
        try:
            address = ipaddress.ip_address(ip)
        except ValueError:
            return "unknown"
        if address.is_private or address.is_loopback or address.is_reserved or address.is_link_local:
            return "local"
        return "public"

    def country(self, ip):
        if not ip:
            return "", ""
        if self.classify(ip) == "local":
            return "Local network", "LO"
        cached = self.store.geo(ip)
        if cached:
            return cached
        return "", ""

    def queue(self, ip):
        if not self.settings.geoip_enabled or not ip:
            return
        if self.classify(ip) != "public":
            return
        if self.store.geo(ip):
            return
        with self._lock:
            if ip in self._seen:
                return
            self._seen.add(ip)
        try:
            self._queue.put_nowait(ip)
        except queue.Full:
            pass

    def start(self):
        if not self.settings.geoip_enabled:
            return
        if self._thread and self._thread.is_alive():
            return
        self._stop.clear()
        self._thread = threading.Thread(target=self._loop, name="geoip", daemon=True)
        self._thread.start()

    def stop(self):
        self._stop.set()
        self._queue.put(None)
        if self._thread:
            self._thread.join(timeout=5)

    def _loop(self):
        while not self._stop.is_set():
            try:
                ip = self._queue.get(timeout=1)
            except queue.Empty:
                continue
            if ip is None:
                break
            try:
                country, code = self.fetcher(ip)
                self.store.set_geo(ip, country, code, self.clock())
            except Exception:
                pass
            finally:
                with self._lock:
                    self._seen.discard(ip)

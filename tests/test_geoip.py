# SOC-EMPLOYEE-SM
# © 2026 Mohamed Abu Al-Saud Izzat. All rights reserved. @A_Y_TR
from soc_employee_sm.config import Settings
from soc_employee_sm.geoip import Resolver
from soc_employee_sm.storage import Store


def build(tmp_path, fetcher=None, enabled=True):
    settings = Settings(database_path=str(tmp_path / "events.db"), geoip_enabled=enabled)
    store = Store(settings.database_path)
    return Resolver(settings, store, fetcher=fetcher or (lambda ip: ("Egypt", "EG"))), store


def test_private_address_is_local(tmp_path):
    resolver, _ = build(tmp_path)
    assert resolver.classify("192.168.1.10") == "local"
    assert resolver.classify("10.0.0.5") == "local"
    assert resolver.classify("127.0.0.1") == "local"
    assert resolver.country("192.168.1.10") == ("Local network", "LO")


def test_public_address_is_public(tmp_path):
    resolver, _ = build(tmp_path)
    assert resolver.classify("8.8.8.8") == "public"


def test_unknown_value_is_unknown(tmp_path):
    resolver, _ = build(tmp_path)
    assert resolver.classify("not-an-ip") == "unknown"


def test_country_comes_from_cache(tmp_path):
    resolver, store = build(tmp_path)
    store.set_geo("8.8.8.8", "Egypt", "EG", 1)
    assert resolver.country("8.8.8.8") == ("Egypt", "EG")


def test_queue_skips_private_and_disabled(tmp_path):
    resolver, store = build(tmp_path)
    resolver.queue("192.168.1.5")
    assert resolver._queue.empty()
    disabled, _ = build(tmp_path / "other", enabled=False)
    disabled.queue("8.8.8.8")
    assert disabled._queue.empty()


def test_queue_resolves_and_caches(tmp_path):
    resolver, store = build(tmp_path, fetcher=lambda ip: ("Egypt", "EG"))
    resolver.queue("8.8.8.8")
    resolver.start()
    try:
        for _ in range(60):
            if store.geo("8.8.8.8"):
                break
            import time

            time.sleep(0.05)
    finally:
        resolver.stop()
    assert store.geo("8.8.8.8") == ("Egypt", "EG")


def test_fetch_error_does_not_crash_worker(tmp_path):
    def boom(ip):
        raise RuntimeError("network down")

    resolver, store = build(tmp_path, fetcher=boom)
    resolver.queue("8.8.8.8")
    resolver.start()
    try:
        import time

        time.sleep(0.3)
    finally:
        resolver.stop()
    assert store.geo("8.8.8.8") is None

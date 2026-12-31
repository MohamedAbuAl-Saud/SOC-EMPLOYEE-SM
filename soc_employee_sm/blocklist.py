# SOC-EMPLOYEE-SM
# © 2026 Mohamed Abu Al-Saud Izzat. All rights reserved. @A_Y_TR
import ipaddress
import time

from .requestinfo import client_ip


def is_blockable(ip):
    try:
        address = ipaddress.ip_address(ip)
    except ValueError:
        return False
    return not (address.is_private or address.is_loopback or address.is_reserved or address.is_link_local or address.is_multicast)


class BlockList:
    def __init__(self, store, settings):
        self.store = store
        self.settings = settings

    def active(self):
        return self.store.active_blocks()

    def is_blocked(self, ip):
        if not self.settings.ip_blocking_enabled:
            return False
        return self.store.active_block(ip) is not None

    def consider(self, incident):
        if incident is None or not self.settings.ip_blocking_enabled:
            return None
        if not incident["escalated"]:
            return None
        if incident["severity"] not in ("high", "critical"):
            return None
        ip = incident["ip"]
        if not is_blockable(ip):
            return None
        if self.store.active_block(ip):
            return None
        confirmed = self.store.escalated_incidents_for(ip, hours=self.settings.ip_block_window_hours)
        if confirmed < self.settings.ip_block_threshold:
            return None
        return self.block(ip, "confirmed incidents: %d" % confirmed, actor="automatic")

    def block(self, ip, reason, actor="manual", minutes=None):
        if not is_blockable(ip):
            raise ValueError("refusing to block a private, reserved or invalid address")
        if self.settings.is_exempt(ip):
            raise ValueError("%s is exempt in EXEMPT_IPS, so it is never blocked" % ip)
        minutes = self.settings.ip_block_minutes if minutes is None else int(minutes)
        self.store.add_block(ip, reason, actor, minutes)
        self.store.add_audit(
            {
                "ts": time.strftime("%Y-%m-%d %H:%M:%S", time.gmtime()),
                "actor": actor,
                "action": "ip.block",
                "target": ip,
                "detail": "%s; %d minutes" % (reason, minutes),
                "ip": "",
            }
        )
        return ip

    def unblock(self, ip, actor):
        removed = self.store.remove_block(ip)
        self.store.add_audit(
            {
                "ts": time.strftime("%Y-%m-%d %H:%M:%S", time.gmtime()),
                "actor": actor,
                "action": "ip.unblock",
                "target": ip,
                "detail": "manual unblock",
                "ip": "",
            }
        )
        return removed

    def expire(self):
        return self.store.expire_blocks()


def request_ip(settings):
    return client_ip(settings)

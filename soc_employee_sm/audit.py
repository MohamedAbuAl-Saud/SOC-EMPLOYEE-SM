# SOC-EMPLOYEE-SM
# © 2026 Mohamed Abu Al-Saud Izzat. All rights reserved. @A_Y_TR
import time


class AuditLog:
    def __init__(self, store):
        self.store = store

    def record(self, actor, action, target="", detail="", ip=""):
        return self.store.add_audit(
            {
                "ts": time.strftime("%Y-%m-%d %H:%M:%S", time.gmtime()),
                "actor": actor or "anonymous",
                "action": action,
                "target": target,
                "detail": detail[:500],
                "ip": ip,
            }
        )

    def entries(self, limit=200, actor=None, action=None):
        return self.store.audit_entries(limit=limit, actor=actor, action=action)

# SOC-EMPLOYEE-SM
# © 2026 Mohamed Abu Al-Saud Izzat. All rights reserved. @A_Y_TR
import hashlib
import hmac
import os
import time

ROLES = ("owner", "analyst")

PERMISSIONS = {
    "owner": {
        "view",
        "incident_state",
        "manage_accounts",
        "manage_rules",
        "manage_settings",
        "view_audit",
        "view_status",
    },
    "analyst": {"view"},
}


def hash_password(password, salt=None):
    salt = salt or os.urandom(16)
    digest = hashlib.scrypt(password.encode("utf-8"), salt=salt, n=2**14, r=8, p=1, dklen=32)
    return "scrypt$%s$%s" % (salt.hex(), digest.hex())


def verify_password(password, stored):
    try:
        scheme, salt_hex, digest_hex = stored.split("$")
    except (AttributeError, ValueError):
        return False
    if scheme != "scrypt":
        return False
    digest = hashlib.scrypt(password.encode("utf-8"), salt=bytes.fromhex(salt_hex), n=2**14, r=8, p=1, dklen=32)
    return hmac.compare_digest(digest.hex(), digest_hex)


def allowed(role, permission):
    return permission in PERMISSIONS.get(role, set())


class Accounts:
    def __init__(self, store):
        self.store = store

    def bootstrap(self, username, password):
        if self.store.account_count() == 0:
            self.store.create_account(username, hash_password(password), "owner")

    def authenticate(self, username, password):
        account = self.store.account(username)
        if not account or not account["active"]:
            return None
        if not verify_password(password, account["password_hash"]):
            return None
        self.store.touch_login(username, time.strftime("%Y-%m-%d %H:%M:%S"))
        return {"username": account["username"], "role": account["role"]}

    def authenticate_password(self, password):
        if not password:
            return None
        for row in self.store.accounts():
            if not row["active"]:
                continue
            account = self.store.account(row["username"])
            if account and verify_password(password, account["password_hash"]):
                self.store.touch_login(account["username"], time.strftime("%Y-%m-%d %H:%M:%S"))
                return {"username": account["username"], "role": account["role"]}
        return None

    def create(self, username, password, role, actor):
        if role not in ROLES:
            raise ValueError("unknown role %s" % role)
        if not username or len(username) < 3:
            raise ValueError("username must be at least 3 characters")
        if len(password) < 8:
            raise ValueError("password must be at least 8 characters")
        self.store.create_account(username, hash_password(password), role)
        return self.store.account(username)

    def change_password(self, username, password):
        if len(password) < 8:
            raise ValueError("password must be at least 8 characters")
        self.store.set_password(username, hash_password(password))

    def set_active(self, username, active):
        self.store.set_account_active(username, 1 if active else 0)

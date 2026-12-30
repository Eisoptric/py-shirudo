"""Local dashboard accounts. Session roles and absolute expiry stay in memory."""

from collections import deque
import hashlib
import os
import secrets
import threading
import time


class LoginBusy(Exception):
    pass


class DashboardAccounts:
    """Two roles. Sessions belong to one operator process and expire on restart."""

    TTL = 8 * 60 * 60
    MAX_SESSIONS = 128

    def __init__(self, admin_password, guest_password=None):
        self._lock = threading.Lock()
        self._workers = threading.BoundedSemaphore(2)
        self._failures = deque(maxlen=12)
        self._sessions = {}
        self._accounts = {}
        for name, password in (("admin", admin_password), ("guest", guest_password)):
            if password is None and name == "guest":
                continue
            if not isinstance(password, str) or not 1 <= len(password) <= 256:
                raise ValueError("invalid dashboard password length")
            salt = secrets.token_bytes(16)
            self._accounts[name] = (salt, self._derive(password, salt))

    @staticmethod
    def _derive(password, salt):
        return hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), salt, 600_000)

    @classmethod
    def configured(cls, admin_token, demo=False):
        # Keep old API clients compatible. Only the local demo opts into sample passwords.
        admin = os.environ.get("DEPEND_SHIRUDO_OP_ADMIN_PASSWORD")
        guest = os.environ.get("DEPEND_SHIRUDO_OP_GUEST_PASSWORD")
        if demo:
            return cls(admin if admin is not None else "admin", guest if guest is not None else "guest")
        if any(value is not None and len(value) < 12 for value in (admin, guest)):
            raise ValueError("configured dashboard passwords must have at least 12 characters")
        return cls(admin if admin is not None else admin_token, guest)

    def login(self, name, password):
        if (not isinstance(name, str) or not isinstance(password, str)
                or not 1 <= len(name) <= 64 or not 1 <= len(password) <= 256):
            return None
        with self._lock:
            now = time.monotonic()
            while self._failures and now - self._failures[0] >= 60:
                self._failures.popleft()
            if len(self._failures) >= self._failures.maxlen:
                raise LoginBusy()
        if not self._workers.acquire(blocking=False):
            raise LoginBusy()
        try:
            salt, expected = self._accounts.get(name, self._accounts["admin"])
            valid = secrets.compare_digest(self._derive(password, salt), expected) and name in self._accounts
        finally:
            self._workers.release()
        with self._lock:
            now = time.monotonic()
            if not valid:
                self._failures.append(now)
                return None
            self._sessions = {k: entry for k, entry in self._sessions.items() if entry[1] > now}
            if len(self._sessions) >= self.MAX_SESSIONS:
                self._sessions.pop(next(iter(self._sessions)))
            token = secrets.token_urlsafe(32)
            self._sessions[token] = (name, now + self.TTL)
            return token

    def role(self, token):
        with self._lock:
            entry = self._sessions.get(token)
            if entry and entry[1] > time.monotonic():
                return entry[0]
            self._sessions.pop(token, None)
            return None

    def logout(self, token):
        with self._lock:
            self._sessions.pop(token, None)


def guest_replica(replica):
    if not replica:
        return replica
    packages = []
    for item in replica["packages"]:
        advisories = [dict(row, case=None, reason=None, reach=None, triage_reason=None)
                      for row in item.get("advisories", [])]
        packages.append(dict(item, advisories=advisories))
    return dict(replica, packages=packages)


def guest_view(state):
    """Create the read-only projection without mutating the admin state."""
    view = {key: state[key] for key in (
        "now", "started", "deployment", "packages", "counts", "history", "passes", "usage_total", "tree")}
    view["operator"] = {k: state["operator"].get(k) for k in (
        "version", "interval", "soak", "soak_calls", "soak_by", "jobs", "budget", "effort")}
    view["settings"] = {}
    view["audits"] = {}
    view["events"] = [{k: event[k] for k in (
        "ts", "event", "host", "service", "id", "mode", "generation", "category") if k in event}
        for event in state["events"]]
    view["notices"] = []
    view["scan"] = {k: state["scan"].get(k) for k in (
        "running", "pass_started", "last_finished", "next_at", "passes", "usage", "calls_now", "pending")}
    view["scan"].update(enabled=False, progress=[], log=[], paused=None)
    view["targets"] = [dict(target, source=None) for target in state["targets"]]
    view["advisories"] = [dict(row, case=None, reach=None, reason=None, triage_reason=None)
                          for row in state["advisories"]]
    view["adapters"] = dict(state["adapters"], lab=dict(state["adapters"]["lab"], enabled=False))
    if "replica" in state:
        view["replica"] = guest_replica(state["replica"])
    return view

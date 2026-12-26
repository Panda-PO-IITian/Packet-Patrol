"""Bounded per-process login limits for a single API worker."""

import secrets
from collections import OrderedDict, deque
from time import monotonic

from fastapi import HTTPException

from app.core.security import hash_password


class LoginGuard:
    def __init__(self):
        self.windows: OrderedDict[tuple[str, str], deque[float]] = OrderedDict()
        self.dummy_hash = hash_password(secrets.token_urlsafe(32))

    def check(self, address: str, username: str):
        now = monotonic()
        for key, limit in [(("ip", address), 60), (("account", username), 8)]:
            attempts = self.windows.setdefault(key, deque())
            self.windows.move_to_end(key)
            if len(self.windows) > 8192:
                self.windows.popitem(last=False)
            while attempts and attempts[0] <= now - 60:
                attempts.popleft()
            if len(attempts) >= limit:
                raise HTTPException(
                    429, "Too many attempts. Try again in a minute.", headers={"Retry-After": "60"}
                )
            attempts.append(now)

    def success(self, username: str):
        self.windows.pop(("account", username), None)


login_guard = LoginGuard()

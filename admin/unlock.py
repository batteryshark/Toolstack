"""The unlock: who may change things on the admin page, and for how long.

Signing in is enough to look, start, stop and revoke (``OPEN``). Everything else also needs an unlock: the owner
presses Unlock and approves a Nod card on a trusted device by typing the code the page shows. It lasts ten minutes
and is kept only in memory. It ends at once when that device is no longer trusted.

Two details carry the weight:

- An unlock is a random key that only the browser that asked receives. It travels in a form field or a header, never
  in a cookie, because browsers send a cookie to every port of a host name: a stolen cookie finds the page locked.
- The code is shown only there too. Somebody else who is signed in can press Unlock, but the owner has no code to
  type into that card, so it can't be approved out of habit.
"""

from __future__ import annotations

import logging
import secrets
import threading
from dataclasses import dataclass
from time import monotonic

from starlette.routing import Match

log = logging.getLogger(__name__)

SECONDS = 600          # how long an unlock lasts
ANSWER_WITHIN = 300    # how long its card may be answered
PAUSE = 10             # between two cards, so nobody can flood the owner's phone
HEADER = "X-Toolstack-Unlock"
FIELD = "_unlock"

# What needs no unlock, because it shows no secret and adds no power. A route that isn't listed is locked.
OPEN = frozenset(
    [("GET", path) for path in (
        "/login", "/", "/config", "/callers/{name}/settings", "/callers/{name}/policy", "/callers/{name}/tools",
        "/tools", "/tools/new", "/tools/add", "/tools/{tool_id}/edit", "/toolstack", "/unlock")]
    + [("POST", path) for path in (
        "/login", "/logout", "/unlock", "/broker/{action}", "/toolyard/tools/{tool_id}/{action}",   # start, stop, restart
        "/callers/revoke", "/tokens/revoke", "/toolstack/check")]
    + [("DELETE", "/unlock")])


def is_open(app, scope) -> bool:
    """Whether the route that will answer this request is on the list. No route at all is open: it's a 404."""
    for route in app.router.routes:
        if route.matches(scope)[0] is Match.FULL:
            return (scope["method"], getattr(route, "path", None)) in OPEN
    return True


class Refused(Exception):
    """No card was sent. The message is for the owner."""

    def __init__(self, status: int, message: str):
        super().__init__(message)
        self.status = status


@dataclass
class _Unlock:
    session: str
    ref: str
    code: str
    ends: float           # of the wait for an answer, then of the unlock
    device: dict | None = None   # the one that approved it


class Unlocks:
    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._by_key: dict[str, _Unlock] = {}
        self._asked = float("-inf")

    def ask(self, session: str, surface) -> dict:
        """Send the card. Returns the key and the code, which nobody can get a second time."""
        from broker.surface_nod import NoTrustedDevice
        with self._lock:
            now = monotonic()
            if now - self._asked < PAUSE:
                raise Refused(429, "A card was sent a moment ago. Wait a few seconds, then press Unlock again.")
            self._asked = now
            replaced = [u for u in self._by_key.values() if u.device is None]
            self._by_key = {key: u for key, u in self._by_key.items() if u.device and u.ends > now}
        code = f"{secrets.randbelow(10 ** 4):04d}"
        try:
            if surface is None:
                raise Refused(503, "Nod isn't set up. On the host, run: python3 -m admin set-nod URL")
            for unlock in replaced:
                surface.cancel(unlock.ref)
            ref = surface.ask_unlock(code, SECONDS, ANSWER_WITHIN)
        except NoTrustedDevice:
            raise Refused(503, "No device is trusted. On the host, run: python3 -m admin trust-device NAME") from None
        except (OSError, ValueError) as exc:
            log.warning("could not send the unlock card: %s", exc)
            raise Refused(503, "Nod didn't take the card, so the page stays locked. If Nod is down, make the change "
                               "on the host.") from None
        key = secrets.token_urlsafe(32)
        with self._lock:
            self._by_key[key] = _Unlock(session, ref, code, monotonic() + ANSWER_WITHIN)
        return {"key": key, "code": code, "state": "waiting"}

    def look(self, key: str, session: str, surface, trusted: list[dict]) -> tuple[dict, tuple | None]:
        """The state for whoever holds ``key``, and the audit event if the card was just answered."""
        unlock = self._get(key, session)
        if unlock is None:
            return {"state": "locked"}, None
        event = None
        if unlock.device is None:
            try:
                device = surface.unlocked(unlock.ref, unlock.code) if surface else None
            except OSError:
                device = None   # Nod can't be reached right now; keep waiting
            except ValueError as why:
                self.end(key, session)
                return {"state": "locked", "why": f"Still locked: {why}."}, ("unlock_refused", {"reason": str(why)})
            if device is None:
                return {"state": "waiting"}, None
            with self._lock:
                if unlock.device is None:
                    unlock.device, unlock.ends = device, monotonic() + SECONDS
                    event = ("unlocked", {"device": device["name"]})
        if not self.allows(key, session, trusted):
            return {"state": "locked", "why": "Locked: the device that approved is no longer trusted."}, event
        return {"state": "unlocked", "left": int(unlock.ends - monotonic())}, event

    def allows(self, key: str, session: str, trusted: list[dict]) -> bool:
        unlock = self._get(key, session)
        if unlock is None or unlock.device is None:
            return False
        if unlock.device not in trusted:
            self.end(key, session)   # for good, even if the device is trusted again
            return False
        return True

    def end(self, key: str, session: str) -> _Unlock | None:
        with self._lock:
            unlock = self._by_key.get(key)
            return self._by_key.pop(key) if unlock and unlock.session == session else None

    def end_session(self, session: str) -> None:
        with self._lock:
            self._by_key = {key: u for key, u in self._by_key.items() if u.session != session}

    def _get(self, key: str, session: str) -> _Unlock | None:
        with self._lock:
            unlock = self._by_key.get(key)
            return unlock if unlock and unlock.session == session and monotonic() < unlock.ends else None

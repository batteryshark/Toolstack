"""Password hashing, signed browser sessions, and CSRF tokens.

The password and session helpers derive from the previous broker-panel
(stdlib ``scrypt`` + HMAC, no external dependency). Passwords use
``scrypt`` because they are human-chosen and low-entropy; this is deliberately
different from broker *tokens*, which are high-entropy random and only SHA-256
hashed (see :mod:`broker.identity`).

CSRF protection uses a synchronizer token derived from the session value. A
cross-site attacker can drive the browser to POST but cannot read the session
cookie, so cannot compute a matching token; this closes a gap the old panel had.
Session and CSRF HMACs have distinct purpose prefixes. Tokens are ``v2`` and
name their signing key; nothing else is accepted.
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import secrets
import time
import json
import fcntl
import os

from . import settings
from .settings import SessionKey, SessionKeyring


_SCRYPT_N, _SCRYPT_R, _SCRYPT_P = 65536, 8, 1
# hashlib's default 32 MiB cap rejects n=65536 outright.
_SCRYPT_MAXMEM = 128 * 1024 * 1024


def hash_password(password: str) -> str:
    salt = secrets.token_bytes(16)
    n, r, p = _SCRYPT_N, _SCRYPT_R, _SCRYPT_P
    digest = hashlib.scrypt(password.encode("utf-8"), salt=salt, n=n, r=r, p=p, maxmem=_SCRYPT_MAXMEM)
    return "$".join(
        [
            "scrypt",
            str(n),
            str(r),
            str(p),
            base64.urlsafe_b64encode(salt).decode("ascii"),
            base64.urlsafe_b64encode(digest).decode("ascii"),
        ]
    )


def verify_password(password: str, encoded: str) -> bool:
    try:
        scheme, raw_n, raw_r, raw_p, raw_salt, raw_digest = encoded.split("$", 5)
        if scheme != "scrypt":
            return False
        salt = base64.urlsafe_b64decode(raw_salt.encode("ascii"))
        expected = base64.urlsafe_b64decode(raw_digest.encode("ascii"))
        actual = hashlib.scrypt(
            password.encode("utf-8"),
            salt=salt,
            n=int(raw_n),
            r=int(raw_r),
            p=int(raw_p),
            maxmem=_SCRYPT_MAXMEM,
        )
    except Exception:
        return False
    return hmac.compare_digest(actual, expected)


def needs_rehash(encoded: str) -> bool:
    """True when a stored hash was made with weaker parameters than today's.
    The caller rehashes at the next successful login, the only moment the
    password is available."""
    try:
        _, raw_n, raw_r, raw_p, _ = encoded.split("$", 4)
        return int(raw_n) < _SCRYPT_N or int(raw_r) < _SCRYPT_R or int(raw_p) < _SCRYPT_P
    except ValueError:
        return True


def _mac(key: SessionKey, purpose: str, message: str) -> str:
    return hmac.new(key.secret.encode("utf-8"), f"{purpose}|{message}".encode("utf-8"),
                    hashlib.sha256).hexdigest()


def sign_session(username: str, keyring: SessionKeyring, ttl_seconds: int) -> str:
    """``v2|<kid>|<user>|<exp>|<sid>|<hmac>``, base64url. The kid names the
    signing key so it can be rotated while sessions are live."""
    key = keyring.active
    expires_at = int(time.time()) + ttl_seconds
    message = f"v2|{key.kid}|{username}|{expires_at}|{secrets.token_hex(16)}"
    raw = f"{message}|{_mac(key, 'session-v2', message)}".encode("utf-8")
    return base64.urlsafe_b64encode(raw).decode("ascii")


def _open_session(cookie: str | None, keyring: SessionKeyring):
    """(username, expires_at, session_id, key) for a well-signed, unexpired
    token; None otherwise. Revocation is checked by verify_session."""
    if not isinstance(cookie, str) or not cookie:
        return None
    try:
        decoded = base64.urlsafe_b64decode(cookie.encode("ascii")).decode("utf-8")
        version, kid, username, raw_expires, session_id, signature = decoded.split("|")
        expires_at = int(raw_expires)
        if (version != "v2" or len(session_id) != 32
                or any(c not in "0123456789abcdef" for c in session_id)):
            return None
    except Exception:
        return None
    key = keyring.key(kid)
    if key is None or expires_at < int(time.time()):
        return None
    expected = _mac(key, "session-v2", f"v2|{kid}|{username}|{expires_at}|{session_id}")
    if not signature.isascii() or not hmac.compare_digest(signature, expected):
        return None
    return username, expires_at, session_id, key


def verify_session(cookie: str | None, keyring: SessionKeyring) -> str | None:
    session = _open_session(cookie, keyring)
    if session is None:
        return None
    try:
        if session[2] in _revoked_sessions():
            return None
    except (OSError, ValueError, TypeError):
        return None
    return session[0]


def _revoked_sessions() -> dict:
    path = settings.config_dir() / "revoked-sessions.json"
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except FileNotFoundError:
        return {}
    if not isinstance(data, dict) or any(not isinstance(v, int) for v in data.values()):
        raise ValueError("invalid session revocations")
    return data


def revoke_session(token: str, keyring: SessionKeyring) -> None:
    """Persist revocation until expiry, serializing writers across admin processes."""
    directory = settings.config_dir()
    settings._private_directory(directory)
    fd = os.open(directory / "revoked-sessions.lock", os.O_CREAT | os.O_RDWR | os.O_NOFOLLOW, 0o600)
    try:
        fcntl.flock(fd, fcntl.LOCK_EX)
        if verify_session(token, keyring) is None:
            return
        _, expiry, session_id, _ = _open_session(token, keyring)
        revoked = {key: value for key, value in _revoked_sessions().items() if value >= int(time.time())}
        if len(revoked) >= 4096:
            # Bound state without making any revoked token valid again.
            settings.rotate_session_key()
            revoked = {}
        else:
            revoked[session_id] = expiry
        settings._write_private(directory / "revoked-sessions.json", json.dumps(revoked))
    finally:
        os.close(fd)


def csrf_token(session_value: str, keyring: SessionKeyring) -> str:
    """A CSRF token bound to one session: an HMAC over the session cookie under
    the key that signed it, so it lives exactly as long as the session does.
    Empty when the session itself does not verify."""
    session = _open_session(session_value, keyring)
    return _mac(session[3], "csrf-v2", session_value) if session else ""


def verify_csrf(token: str | None, session_value: str | None, keyring: SessionKeyring) -> bool:
    if not isinstance(token, str) or not token or not token.isascii():
        return False
    expected = csrf_token(session_value, keyring)
    return bool(expected) and hmac.compare_digest(token, expected)

"""Where the admin app keeps its own files, and a few login knobs.

Login credentials (the scrypt password hash and the HMAC session keyring) live
under the XDG config dir; supervisor state and the broker log live under the XDG
state dir, mirroring how the rest of Toolstack is laid out. Secret files are
written ``0600``. None of this is the broker's data (that is the SQLite file the
``BrokerRunConfig`` points at).
"""

from __future__ import annotations

import hmac
import ipaddress
import json
import os
import secrets
import tempfile
import time
from dataclasses import dataclass, field
from pathlib import Path


def _xdg(env: str, default: str) -> Path:
    return Path(os.environ.get(env) or os.path.expanduser(default))


def config_dir() -> Path:
    return _xdg("XDG_CONFIG_HOME", "~/.config") / "toolstack" / "admin"


def state_dir() -> Path:
    return _xdg("XDG_STATE_HOME", "~/.local/state") / "toolstack" / "admin"


def password_hash_file() -> Path:
    return config_dir() / "password.hash"


def session_secret_file() -> Path:
    return config_dir() / "session.key"


def admin_username() -> str:
    return os.environ.get("TOOLSTACK_ADMIN_USERNAME", "admin")


def _is_loopback(host: str) -> bool:
    if host == "localhost":
        return True
    try:
        return ipaddress.ip_address(host).is_loopback
    except ValueError:
        return False


def allow_nonloopback() -> bool:
    """Opt-in (``TOOLSTACK_ADMIN_ALLOW_NONLOOPBACK=1``) required to bind the admin off loopback:
    binding 0.0.0.0 / a LAN IP on a bare host exposes the panel to the network. The container
    sets it, because there the boundary is Docker's publish-to-127.0.0.1 mapping instead."""
    return os.environ.get("TOOLSTACK_ADMIN_ALLOW_NONLOOPBACK", "").lower() in ("1", "true", "yes")


def admin_host() -> str:
    """The admin's bind host: 127.0.0.1 by default. `TOOLSTACK_ADMIN_HOST` overrides it (only
    sensible inside a container, which must bind 0.0.0.0 and relies on Docker's
    publish-to-127.0.0.1 mapping as its boundary). A non-loopback host **fails closed** unless
    `TOOLSTACK_ADMIN_ALLOW_NONLOOPBACK=1` is also set. Mirrors the broker's `TOOLSTACK_BROKER_HOST`."""
    host = os.environ.get("TOOLSTACK_ADMIN_HOST") or "127.0.0.1"
    if not _is_loopback(host) and not allow_nonloopback():
        raise SystemExit(
            f"refusing to bind the admin to non-loopback host {host!r} without "
            "TOOLSTACK_ADMIN_ALLOW_NONLOOPBACK=1; binding off 127.0.0.1 exposes the "
            "unauthenticated-by-network panel; set it only behind a tunnel/proxy you trust "
            "(and set TOOLSTACK_ADMIN_SECURE_COOKIE=1 there).")
    return host


def cookie_secure() -> bool:
    """Mark the session cookie Secure (the browser sends it only over https). Off by default:
    loopback and the container's http-behind-publish both serve plain http. Set
    ``TOOLSTACK_ADMIN_SECURE_COOKIE=1`` when the panel is reached over TLS (the recommended
    remote setup) so the session cookie can't leak over a plaintext hop."""
    return os.environ.get("TOOLSTACK_ADMIN_SECURE_COOKIE", "").lower() in ("1", "true", "yes")


def session_ttl_seconds() -> int:
    return int(os.environ.get("TOOLSTACK_ADMIN_SESSION_TTL", str(12 * 60 * 60)))


def tool_runner_backend() -> str:
    """The toolyard runner backend (process/docker), matching the CLI's default."""
    return os.environ.get("TOOLSTACK_RUNNER", "process")


def sps_env_path() -> str:
    """The runner's sps.env path (mode 0600-gated)."""
    return os.environ.get("TOOLSTACK_SPS_ENV", "/etc/toolstack/sps.env")


def sps_backend_name() -> str:
    """The active SPS plugin (infisical / hashicorp_vault / localfile)."""
    return os.environ.get("TOOLSTACK_SPS_PLUGIN") or os.environ.get("SP_PLUGIN", "localfile")


def sps_info() -> dict:
    """Display-only summary of the SPS backend wiring for the tool editor."""
    return {
        "env_path": sps_env_path(),
        "plugin": sps_backend_name(),
        "host": os.environ.get("TOOLSTACK_SPS_HOST", "127.0.0.1"),
        "port": int(os.environ.get("TOOLSTACK_SPS_PORT", "8743")),
    }


def _write_private(path: Path, data: str) -> None:
    _private_directory(path.parent)
    fd, name = tempfile.mkstemp(prefix=".admin-", dir=path.parent)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as stream:
            stream.write(data)
            stream.flush()
            os.fsync(stream.fileno())
        os.replace(name, path)
    finally:
        if os.path.exists(name):
            os.unlink(name)


def _private_directory(path: Path) -> None:
    """Create missing ancestors privately; reject an unsafe immediate state parent."""
    if not path.exists():
        _private_directory(path.parent)
        path.mkdir(mode=0o700, exist_ok=True)
    if path.is_symlink() or not path.is_dir() or path.stat().st_mode & 0o022:
        raise PermissionError("admin state directory must not be group/world writable")


def read_password_hash() -> str | None:
    """The stored admin password hash, or None if no password has been set."""
    path = password_hash_file()
    return path.read_text(encoding="utf-8").strip() if path.exists() else None


def write_password_hash(encoded: str) -> None:
    _write_private(password_hash_file(), encoded)


@dataclass(frozen=True)
class SessionKey:
    kid: str
    secret: str = field(repr=False)


@dataclass(frozen=True)
class SessionKeyring:
    """The key that signs sessions, plus the one it replaced while that one's
    grace period lasts. Tokens name their key by ``kid``."""
    active: SessionKey
    previous: SessionKey | None = None

    def key(self, kid: str) -> SessionKey | None:
        for candidate in (self.active, self.previous):
            if candidate is not None and hmac.compare_digest(candidate.kid, kid):
                return candidate
        return None


def read_session_keyring() -> SessionKeyring:
    """Parse ``session.key``. Anything but a keyring written by this version
    raises ValueError: a pre-keyring raw secret is replaced with
    ``python3 -m admin rotate-session-key --hard``, never read."""
    try:
        data = json.loads(session_secret_file().read_text(encoding="utf-8"))
        active = SessionKey(data["active"]["kid"], data["active"]["secret"])
        previous = data["previous"]
        if previous is not None:
            expired = int(previous["expires_at"]) < time.time()
            previous = None if expired else SessionKey(previous["kid"], previous["secret"])
        keys = [key for key in (active, previous) if key is not None]
        if any(not isinstance(v, str) or not v for key in keys for v in (key.kid, key.secret)):
            raise ValueError
    except (KeyError, TypeError, ValueError):
        raise ValueError(
            "session.key is not a session keyring; run: python3 -m admin rotate-session-key --hard"
        ) from None
    return SessionKeyring(active, previous)


def load_or_create_session_keyring() -> SessionKeyring:
    """The persisted keyring, created on first run."""
    if session_secret_file().exists():
        return read_session_keyring()
    return rotate_session_key()


def rotate_session_key(grace_seconds: int = 0) -> SessionKeyring:
    """Install a fresh signing key. With ``grace_seconds`` the replaced key
    keeps verifying existing sessions until it expires; without it every
    session is logged out on its next request (a password change does this)."""
    previous = None
    if grace_seconds > 0:
        old = read_session_keyring().active
        previous = {"kid": old.kid, "secret": old.secret,
                    "expires_at": int(time.time()) + grace_seconds}
    active = {"kid": secrets.token_hex(8), "secret": secrets.token_urlsafe(32),
              "created_at": int(time.time())}
    _write_private(session_secret_file(), json.dumps({"active": active, "previous": previous}))
    return read_session_keyring()

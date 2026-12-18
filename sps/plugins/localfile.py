"""Encrypted local file plugin for SPS.

An encrypted-at-rest vault on disk: scrypt derives a 256-bit key from the
operator passphrase and AES-256-GCM seals the JSON payload. The envelope names
its own cipher, KDF and parameters, and that header is authenticated as AAD, so
a later algorithm or parameter change is `sps rekey-vault`, not a format break.

This runtime reads and writes envelope version 2 only. A version 1 (Fernet)
vault is converted once, offline, by `scripts/migrate_vault_v1_to_v2.py`.

`cryptography` is imported lazily so the SPS stays stdlib-only when the
localfile plugin isn't used.
"""
from __future__ import annotations

import base64
import hashlib
import json
import os
import fcntl
import threading
from contextlib import contextmanager
from pathlib import Path

from ..config import LocalFileBlock
from ..paths import atomic_write, open_private, private_parent, read_private, validate
from .base import SPSSecretsPlugin


# --- Encryption layer ---------------------------------------------------------

_VAULT_VERSION = 2
_CIPHER = "aes-256-gcm"
_KDF = "scrypt"
_SCRYPT_N = 2 ** 16            # ~64 MiB; also the floor this runtime accepts.
_SCRYPT_R = 8
_SCRYPT_P = 1
_SCRYPT_MAXMEM = 128 * 1024 * 1024  # Includes implementation overhead.
_HEADER_KEYS = ("version", "cipher", "kdf", "salt", "n", "r", "p")
_MIGRATE = "scripts/migrate_vault_v1_to_v2.py"


def _aesgcm():
    try:
        from cryptography.exceptions import InvalidTag
        from cryptography.hazmat.primitives.ciphers.aead import AESGCM
    except ModuleNotFoundError as exc:
        raise RuntimeError(
            "the localfile SPS plugin needs the 'cryptography' package. "
            "Install the extra: pip install 'toolstack[vault]'"
        ) from exc
    return AESGCM, InvalidTag


def _b64(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).decode("ascii")


def _vault_key(passphrase: str, salt: bytes, n: int = _SCRYPT_N,
               r: int = _SCRYPT_R, p: int = _SCRYPT_P) -> bytes:
    """32 raw key bytes. Parameters below the policy floor are refused."""
    if n < _SCRYPT_N or r < _SCRYPT_R or p < _SCRYPT_P:
        raise RuntimeError(f"vault: KDF parameters below policy (n={n}, r={r}, p={p}); "
                           "raise them with `sps rekey-vault`")
    try:
        return hashlib.scrypt(passphrase.encode("utf-8"), salt=salt, n=n, r=r, p=p,
                              dklen=32, maxmem=_SCRYPT_MAXMEM)
    except (ValueError, OverflowError) as exc:
        raise RuntimeError(f"vault: unsupported KDF parameters (n={n}, r={r}, p={p})") from exc


def _vault_passphrase() -> str:
    """Read SP_VAULT_PASSPHRASE, or its owner-private _FILE variant.

    Files must satisfy SPS private-file and canonical private-parent checks.
    Unsafe permissions or links are refused, never repaired.
    """
    direct = os.environ.get("SP_VAULT_PASSPHRASE")
    if direct:
        return direct
    path = os.environ.get("SP_VAULT_PASSPHRASE_FILE")
    if path:
        value = read_private(path).strip()
        if not value:
            raise ValueError("vault passphrase file is empty")
        return value
    raise ValueError(
        "localfile SPS plugin needs SP_VAULT_PASSPHRASE or SP_VAULT_PASSPHRASE_FILE"
    )


def _header(salt: bytes, params: tuple[int, int, int]) -> dict:
    n, r, p = params
    return {"version": _VAULT_VERSION, "cipher": _CIPHER, "kdf": _KDF,
            "salt": _b64(salt), "n": n, "r": r, "p": p}


def _aad(header: dict) -> bytes:
    """The canonical header bytes authenticated with the ciphertext."""
    return json.dumps({key: header[key] for key in _HEADER_KEYS},
                      sort_keys=True, separators=(",", ":")).encode("utf-8")


def _seal(salt: bytes, key: bytes, data: dict, params: tuple[int, int, int]) -> bytes:
    AESGCM, _ = _aesgcm()
    header = _header(salt, params)
    nonce = os.urandom(12)  # fresh per write; never reused under one key
    sealed = AESGCM(key).encrypt(nonce, json.dumps(data).encode("utf-8"), _aad(header))
    envelope = {**header, "nonce": _b64(nonce), "ciphertext": _b64(sealed)}
    return json.dumps(envelope, indent=2).encode("utf-8")


def _parse(blob: str | bytes, where) -> dict:
    """A validated version 2 envelope, or a refusal that names the fix."""
    envelope = json.loads(blob)
    if not isinstance(envelope, dict):
        raise RuntimeError(f"vault {where}: not a vault envelope")
    version = envelope.get("version")
    if version == 1:
        raise RuntimeError(f"vault {where}: version 1 (Fernet) is no longer readable; "
                           f"convert it once with {_MIGRATE}")
    if version != _VAULT_VERSION or envelope.get("cipher") != _CIPHER or envelope.get("kdf") != _KDF:
        raise RuntimeError(
            f"vault {where}: unsupported envelope (version={version!r}, "
            f"cipher={envelope.get('cipher')!r}, kdf={envelope.get('kdf')!r})")
    return envelope


def _open(envelope: dict, key: bytes, where) -> dict:
    AESGCM, InvalidTag = _aesgcm()
    try:
        plaintext = AESGCM(key).decrypt(base64.urlsafe_b64decode(envelope["nonce"]),
                                        base64.urlsafe_b64decode(envelope["ciphertext"]),
                                        _aad(envelope))
    except (InvalidTag, KeyError, ValueError) as exc:
        raise RuntimeError(
            f"vault {where}: wrong passphrase or the file is corrupted/tampered") from exc
    return json.loads(plaintext)


def _write_vault(path: Path, salt: bytes, key: bytes, data: dict,
                 params: tuple[int, int, int] = (_SCRYPT_N, _SCRYPT_R, _SCRYPT_P)) -> None:
    atomic_write(path, _seal(salt, key, data, params))


@contextmanager
def _file_lock(path):
    # A stable sidecar inode, never the atomically replaced vault inode.
    validate(path)
    fd = open_private(str(path) + ".lock", os.O_RDWR | os.O_CREAT)
    try:
        fcntl.flock(fd, fcntl.LOCK_EX)
        yield
    finally:
        os.close(fd)


class _Vault:
    """Encrypted-at-rest store: {tool_id: {field: value}}."""

    def __init__(self, path: str | Path, passphrase: str) -> None:
        self._path = Path(path)
        self._mutex = threading.RLock()
        validate(str(self._path) + ".lock")
        if not self._path.exists():
            raise FileNotFoundError(
                f"no vault at {self._path}: create one with `python3 -m sps.cli init`"
            )
        envelope = _parse(read_private(self._path), self._path)
        self._salt = base64.urlsafe_b64decode(envelope["salt"])
        # Derive with the parameters the vault was written with.
        self._params = (int(envelope["n"]), int(envelope["r"]), int(envelope["p"]))
        self._key = _vault_key(passphrase, self._salt, *self._params)
        self._data = _open(envelope, self._key, self._path)

    def _persist(self) -> None:
        _write_vault(self._path, self._salt, self._key, self._data, self._params)

    def _reload(self):
        envelope = _parse(read_private(self._path), self._path)
        if (base64.urlsafe_b64decode(envelope["salt"]) != self._salt or
                tuple(int(envelope[k]) for k in ("n", "r", "p")) != self._params):
            raise RuntimeError("vault encryption parameters changed; reconnect required")
        self._data = _open(envelope, self._key, self._path)

    def get(self, tool_id: str, field: str):
        with self._mutex, _file_lock(self._path):
            self._reload()
            return self._data.get(tool_id, {}).get(field)

    def has(self, tool_id: str, field: str) -> bool:
        return field in self.list_fields(tool_id)

    def set(self, tool_id: str, field: str, value: str) -> None:
        with self._mutex, _file_lock(self._path):
            self._reload()
            previous = self._data
            candidate = {key: dict(fields) for key, fields in previous.items()}
            candidate.setdefault(tool_id, {})[field] = value
            self._data = candidate
            try:
                self._persist()
            except BaseException:
                self._data = previous
                raise

    def list_fields(self, tool_id: str) -> tuple[str, ...]:
        with self._mutex, _file_lock(self._path):
            self._reload()
            return tuple(self._data.get(tool_id, {}).keys())

    def rekey(self, new_passphrase: str, *,
              params: tuple[int, int, int] = (_SCRYPT_N, _SCRYPT_R, _SCRYPT_P),
              backup: str | Path | None = None) -> None:
        """Re-encrypt under a fresh salt, a new passphrase and/or parameters.

        Run with SPS stopped: a running reader holds the old key and refuses
        the file after it changes. The new envelope is opened in memory before
        it replaces the old one, and `backup` keeps the previous envelope 0600.
        """
        if not new_passphrase:
            raise ValueError("vault passphrase must not be empty")
        with self._mutex, _file_lock(self._path):
            self._reload()
            salt = os.urandom(16)
            key = _vault_key(new_passphrase, salt, *params)
            blob = _seal(salt, key, self._data, params)
            if _open(_parse(blob, self._path), key, self._path) != self._data:
                raise RuntimeError("vault rekey: round-trip verification failed; vault unchanged")
            if backup is not None:
                _write_backup(backup, read_private(self._path).encode("utf-8"))
            atomic_write(self._path, blob)
            self._salt, self._key, self._params = salt, key, params

    @classmethod
    def init(cls, path: str | Path, passphrase: str) -> "_Vault":
        if not passphrase:
            raise ValueError("vault passphrase must not be empty")
        p = Path(path)
        private_parent(p)
        salt = os.urandom(16)
        params = (_SCRYPT_N, _SCRYPT_R, _SCRYPT_P)
        with _file_lock(p):
            if p.exists():
                raise FileExistsError(f"vault already exists at {p}")
            _write_vault(p, salt, _vault_key(passphrase, salt, *params), {}, params)
        return cls(p, passphrase)


def _write_backup(path: str | Path, blob: bytes) -> None:
    """A private copy that never overwrites an earlier backup."""
    private_parent(path)
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
    with os.fdopen(fd, "wb") as out:
        out.write(blob)
        out.flush()
        os.fsync(out.fileno())


# --- SPS plugin -------------------------------------------------------------

class LocalFilePlugin(SPSSecretsPlugin):
    def __init__(self, block: LocalFileBlock, *, passphrase: str | None = None) -> None:
        self._vault_file = block.vault_file
        self._passphrase = passphrase

    def connect(self):
        passphrase = self._passphrase
        if not passphrase:
            passphrase = _vault_passphrase()
        self._backend = _Vault(self._vault_file, passphrase)
        return self

    def get_secret(self, field: str, item: str) -> str:
        # _Vault stores {tool_id: {field: value}}. CS_TUPLE's `item` IS the
        # tool id; `field` is the backend's key under that tool.
        value = self._backend.get(item, field)
        if value is None:
            raise KeyError(f"local vault: {item}.{field} not found")
        return str(value)

    def write_secret(self, field: str, item: str, value: str) -> None:
        # operator-only: no writable allowlist (that's a runtime concern for
        # the tool-side writeback path).
        self._backend.set(item, field, value)

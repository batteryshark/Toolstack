"""The one place SPS builds TLS contexts and loopback certificates.

TLS 1.3 is the only protocol version; there is no 1.2 fallback. Certificates
are short-lived and their key type is a parameter, so replacing an algorithm is
`tls-stage` -> `tls-promote` -> `tls-prune-ca`, never a code change.
"""
from __future__ import annotations

import os
import ssl
import subprocess
import tempfile
from pathlib import Path

DEFAULT_KEY_TYPE = "ecdsa-p256"
DEFAULT_DAYS = 365
# openssl `req -newkey` arguments per key type. mldsa65 needs OpenSSL >= 3.5 on
# both ends; openssl itself reports the failure when it is older.
KEY_TYPES = {
    "ecdsa-p256": ("-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:prime256v1"),
    "ed25519": ("-newkey", "ed25519"),
    "rsa-3072": ("-newkey", "rsa:3072"),
    "mldsa65": ("-newkey", "ML-DSA-65"),
}


def _pin(ctx: ssl.SSLContext) -> ssl.SSLContext:
    ctx.minimum_version = ssl.TLSVersion.TLSv1_3
    return ctx


def build_server_ssl_context(cert_path: str, key_path: str) -> ssl.SSLContext:
    ctx = _pin(ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER))
    ctx.load_cert_chain(certfile=cert_path, keyfile=key_path)
    return ctx


def build_client_ssl_context(ca_file: str | None = None, *, verify: bool = True) -> ssl.SSLContext:
    """Verified client context. `ca_file=None` uses the system trust store;
    `verify=False` is the explicit development opt-out."""
    ctx = _pin(ssl.create_default_context(cafile=ca_file or None))
    if not verify:
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
    return ctx


def generate_self_signed(cert_path: str, key_path: str, subj: str, *,
                         key_type: str = DEFAULT_KEY_TYPE, days: int = DEFAULT_DAYS) -> None:
    """Write a self-signed loopback certificate and its private key (0600)."""
    if key_type not in KEY_TYPES:
        raise ValueError(f"unsupported TLS key type {key_type!r}; choose one of {', '.join(KEY_TYPES)}")
    if type(days) is not int or not 1 <= days <= 825:
        raise ValueError("TLS certificate lifetime must be 1..825 days")
    # subjectAltName is required: Python's ssl rejects CN-only certificates.
    cmd = ["openssl", "req", "-x509", *KEY_TYPES[key_type], "-nodes",
           "-keyout", key_path, "-out", cert_path, "-days", str(days), "-subj", subj,
           "-addext", "subjectAltName=IP:127.0.0.1,DNS:localhost"]
    subprocess.run(cmd, check=True, capture_output=True, umask=0o077)


def cert_expiry_epoch(cert_path: str) -> float:
    out = subprocess.run(["openssl", "x509", "-enddate", "-noout", "-in", cert_path],
                         check=True, capture_output=True, text=True).stdout
    return ssl.cert_time_to_seconds(out.strip().split("=", 1)[1])


def read_pem_certs(path: str) -> list[str]:
    """Every certificate in a PEM file, normalized, in file order."""
    end = "-----END CERTIFICATE-----"
    text = Path(path).read_text(encoding="ascii")
    return [block.strip() + "\n" + end + "\n"
            for block in text.split(end) if "-----BEGIN CERTIFICATE-----" in block]


def replace_file(path: str, data: bytes, mode: int) -> None:
    """Atomic same-directory replace. TLS files live in the operator-owned
    config directory, which is deliberately not an SPS-private directory, so
    this does not use sps.paths."""
    directory = os.path.dirname(os.path.abspath(path))
    fd, tmp = tempfile.mkstemp(prefix=os.path.basename(path) + ".", suffix=".tmp", dir=directory)
    try:
        with os.fdopen(fd, "wb") as out:
            os.fchmod(out.fileno(), mode)
            if os.geteuid() == 0 and os.path.exists(path):
                # Run as root over a service-owned file: keep it readable by the service.
                owner = os.stat(path)
                os.fchown(out.fileno(), owner.st_uid, owner.st_gid)
            out.write(data)
            out.flush()
            os.fsync(out.fileno())
        os.replace(tmp, path)
    finally:
        if os.path.exists(tmp):
            os.unlink(tmp)


def write_ca_bundle(ca_path: str, pem_certs: list[str]) -> None:
    """Replace the client trust bundle atomically, dropping duplicates. Running
    clients notice the new inode and reload (see SPSClient)."""
    unique = list(dict.fromkeys(pem_certs))
    if not unique:
        raise ValueError("refusing to write an empty CA bundle")
    replace_file(ca_path, "".join(unique).encode("ascii"), 0o644)

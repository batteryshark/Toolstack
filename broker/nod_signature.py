"""Who really answered: checking Nod's answers without trusting the Nod server.

Nod writes a card as one text. A device shows that text and signs its digest together with the answer, the
note, and who and which device it is, using a P-256 and an ML-DSA-65 key that never leave it. The format is
nod's docs/signing.md. The broker keeps the public half of each device its operator trusts and accepts an
answer only when one of them signed it, so whoever runs the Nod server can lose or delay an answer but can't
make one up.
"""

from __future__ import annotations

import base64
import hashlib
import json
import os
import re
import tempfile
from pathlib import Path

ALGORITHM = "p256_mldsa65_v1"
_LABEL = b"nod-composite-p256-mldsa65-v1"
_P256_KEY, _MLDSA_KEY, _MLDSA_SIGNATURE = 65, 1952, 3309
_PLAIN = re.compile(r"[A-Za-z0-9_.:+-]{1,128}")


class Unproven(ValueError):
    """The answer isn't provably from a trusted device. The message is ours and safe to log."""


def card_digest(text: str) -> str:
    return hashlib.sha256(b"nod-card-v1\n" + text.encode("utf-8")).hexdigest()


def check(decision: dict, request_id: str, digest: str | None, devices: list[dict]) -> dict:
    """The one of `devices` that signed exactly this answer to the card with this digest, or raise Unproven."""
    signature = decision.get("signature")
    if not isinstance(signature, dict):
        raise Unproven("the answer isn't signed")
    if signature.get("algorithm") != ALGORITHM:
        raise Unproven("the signature uses another algorithm")
    if not digest or signature.get("request_digest") != digest:
        raise Unproven("the signature is for another card")
    who = {"user_id": decision.get("actor_user_id"), "device_id": decision.get("actor_device_id"),
           "key_id": signature.get("key_id")}
    device = next((d for d in devices if all(d[name] == value for name, value in who.items())), None)
    if device is None:
        raise Unproven("the device that answered isn't trusted here")
    text = decision.get("text") or ""
    lines = {"request_id": request_id, "request_digest": digest, "option_id": decision.get("option_id"),
             "option_kind": decision.get("option_kind"), **who, "nonce": signature.get("nonce"),
             "signed_at": signature.get("signed_at")}
    # Each value is one line of what was signed, so none may hold a line break.
    if not isinstance(text, str) or not all(isinstance(v, str) and _PLAIN.fullmatch(v) for v in lines.values()):
        raise Unproven("the answer is malformed")
    lines["text_sha256"] = hashlib.sha256(text.encode("utf-8")).hexdigest()
    signed = "nod-decision-v1\n" + "".join(f"{name}:{value}\n" for name, value in lines.items())
    _verify(device["public_key"], signed.encode("utf-8"), signature.get("signature"))
    return device


def _verify(public_key, signed, signature) -> None:
    from cryptography.exceptions import InvalidSignature, UnsupportedAlgorithm
    from cryptography.hazmat.primitives import hashes
    from cryptography.hazmat.primitives.asymmetric import ec, mldsa
    try:
        key, both = _decode(public_key), _decode(signature)
        split = 3 + int.from_bytes(both[1:3], "big")
        if (key[0] != 1 or len(key) != 1 + _P256_KEY + _MLDSA_KEY
                or both[0] != 1 or len(both) != split + _MLDSA_SIGNATURE):
            raise Unproven("the signature is malformed")
        ec.EllipticCurvePublicKey.from_encoded_point(ec.SECP256R1(), key[1:1 + _P256_KEY]).verify(
            both[3:split], _LABEL + b"\0" + signed, ec.ECDSA(hashes.SHA256()))
        mldsa.MLDSA65PublicKey.from_public_bytes(key[1 + _P256_KEY:]).verify(both[split:], signed, _LABEL)
    except (InvalidSignature, UnsupportedAlgorithm, ValueError, TypeError, IndexError) as exc:
        if isinstance(exc, Unproven):
            raise
        raise Unproven("the signature doesn't match") from None


def _decode(text) -> bytes:
    if not isinstance(text, str):
        raise Unproven("the signature is malformed")
    return base64.b64decode(text + "=" * (-len(text) % 4), altchars=b"-_", validate=True)


def devices_file(db_path: str) -> Path:
    """The trusted devices sit beside the broker's database, under the same owner."""
    return Path(db_path).parent / "nod-devices.json"


def load_devices(path: Path) -> list[dict]:
    fields = {"name", "user_id", "device_id", "key_id", "public_key"}
    try:
        devices = json.loads(path.read_text(encoding="utf-8"))["devices"]
        if all(set(d) == fields and all(isinstance(v, str) for v in d.values()) for d in devices):
            return devices
    except FileNotFoundError:
        return []
    except (KeyError, TypeError, AttributeError):
        pass
    raise ValueError("the trusted devices file is malformed")


def save_devices(path: Path, devices: list[dict]) -> None:
    path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    fd, name = tempfile.mkstemp(prefix=".nod-devices-", dir=path.parent)   # 0600
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as stream:
            json.dump({"devices": devices}, stream, indent=1)
        os.replace(name, path)
    except BaseException:
        Path(name).unlink(missing_ok=True)
        raise

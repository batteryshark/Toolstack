"""A stand-in for one phone: signs answers the way Nod's apps do (nod docs/signing.md)."""

import base64
import hashlib
import json
import uuid

from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, mldsa

LABEL = b"nod-composite-p256-mldsa65-v1"


def _b64(raw):
    return base64.urlsafe_b64encode(raw).decode().rstrip("=")


def card_text(request_id, payload):
    """The card as Nod 2 writes it from a create request."""
    style = {"style": None}
    option = {"style": "default", "requires_text": False, "text_placeholder": None, "destructive": False,
              "foreground": False}
    return json.dumps({
        "id": request_id, "recipients_commitment": "c0", "decision_resolution": "shared", "summary": "",
        "body_markdown": "", "links": [], "image_url": None, "expires_at": None,
        "created_at": "2026-12-24T00:00:00.000Z", **payload,
        "fields": [{**field, **style} for field in payload.get("fields", [])],
        "options": [{**option, **given} for given in payload["options"]],
        "notification": {"title": None, "body": None, **payload["notification"]}}, separators=(",", ":"))


class Device:
    def __init__(self, user="owner", device="device-1", key="key-1"):
        self.user, self.device, self.key = user, device, key
        self.p256, self.mldsa = ec.generate_private_key(ec.SECP256R1()), mldsa.MLDSA65PrivateKey.generate()
        point = self.p256.public_key().public_bytes(serialization.Encoding.X962,
                                                    serialization.PublicFormat.UncompressedPoint)
        self.public_key = _b64(b"\1" + point + self.mldsa.public_key().public_bytes_raw())

    def trusted(self, name="phone"):
        return {"name": name, "user_id": self.user, "device_id": self.device, "key_id": self.key,
                "public_key": self.public_key}

    def signature(self, card, option_id, kind, text=None):
        digest = hashlib.sha256(b"nod-card-v1\n" + card.encode()).hexdigest()
        nonce, at = uuid.uuid4().hex, "2026-12-24T00:01:00.000Z"
        signed = "\n".join(["nod-decision-v1", f"request_id:{json.loads(card)['id']}", f"request_digest:{digest}",
                            f"option_id:{option_id}", f"option_kind:{kind}", f"user_id:{self.user}",
                            f"device_id:{self.device}", f"key_id:{self.key}", f"nonce:{nonce}", f"signed_at:{at}",
                            f"text_sha256:{hashlib.sha256((text or '').encode()).hexdigest()}", ""]).encode()
        der = self.p256.sign(LABEL + b"\0" + signed, ec.ECDSA(hashes.SHA256()))
        both = b"\1" + len(der).to_bytes(2, "big") + der + self.mldsa.sign(signed, LABEL)
        return {"key_id": self.key, "algorithm": "p256_mldsa65_v1", "nonce": nonce, "signed_at": at,
                "request_digest": digest, "signature": _b64(both), "public_key": self.public_key, "verified": True}

    def answer(self, card, kind, text=None):
        option_id = kind.split("_")[0]
        return {"request_id": json.loads(card)["id"], "option_id": option_id, "option_kind": kind,
                "option_label": option_id.title(), "text": text, "actor_user_id": self.user,
                "actor_device_id": self.device, "signature": self.signature(card, option_id, kind, text),
                "resolved_at": "2026-06-17T00:00:00.000Z"}

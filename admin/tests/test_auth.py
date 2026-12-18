"""admin.auth: password hashing, signed sessions, and CSRF tokens, all stdlib.
Round-trips succeed; wrong secrets, tampering, and expiry all fail closed."""

import base64
import hashlib
import hmac
import time
import unittest
import json
import os
import tempfile
from unittest.mock import patch

from admin import auth, settings
from admin.settings import SessionKey, SessionKeyring

KEYS = SessionKeyring(SessionKey("kid-a", "session-secret"))


class Password(unittest.TestCase):
    def test_hash_verify_roundtrip(self):
        h = auth.hash_password("correct horse battery staple")
        self.assertTrue(auth.verify_password("correct horse battery staple", h))
        self.assertFalse(auth.verify_password("wrong", h))

    def test_hash_is_salted(self):
        self.assertNotEqual(auth.hash_password("x"), auth.hash_password("x"))

    def test_verify_rejects_garbage(self):
        self.assertFalse(auth.verify_password("x", "not-a-valid-hash"))

    def test_weaker_stored_hash_still_verifies_and_is_flagged_for_rehash(self):
        salt = b"0123456789abcdef"
        digest = hashlib.scrypt(b"fake-password", salt=salt, n=16384, r=8, p=1)
        old = "$".join(["scrypt", "16384", "8", "1", base64.urlsafe_b64encode(salt).decode(),
                        base64.urlsafe_b64encode(digest).decode()])
        self.assertTrue(auth.verify_password("fake-password", old))
        self.assertTrue(auth.needs_rehash(old))
        new = auth.hash_password("fake-password")
        self.assertEqual(new.split("$")[1:4], ["65536", "8", "1"])
        self.assertFalse(auth.needs_rehash(new))
        self.assertTrue(auth.needs_rehash("not-a-valid-hash"))


class Session(unittest.TestCase):
    SECRET = KEYS

    def test_revocation_prunes_expired_entries_and_corrupt_state_fails_closed(self):
        with tempfile.TemporaryDirectory() as root, patch.dict(os.environ, {"XDG_CONFIG_HOME": root}):
            path = settings.config_dir() / "revoked-sessions.json"
            settings._write_private(path, json.dumps({"expired": 1}))
            token = auth.sign_session("admin", self.SECRET, 60)
            auth.revoke_session(token, self.SECRET)
            self.assertNotIn("expired", json.loads(path.read_text()))
            self.assertIsNone(auth.verify_session(token, self.SECRET))
            fresh = auth.sign_session("admin", self.SECRET, 60)
            settings._write_private(path, "invalid json")
            self.assertIsNone(auth.verify_session(fresh, self.SECRET))

    def test_revocation_capacity_rotates_authority_instead_of_resurrecting_tokens(self):
        with tempfile.TemporaryDirectory() as root, patch.dict(os.environ, {"XDG_CONFIG_HOME": root}):
            key = settings.load_or_create_session_keyring()
            token = auth.sign_session("admin", key, 60)
            path = settings.config_dir() / "revoked-sessions.json"
            settings._write_private(path, json.dumps({str(i): int(time.time()) + 60 for i in range(4096)}))
            auth.revoke_session(token, key)
            new_key = settings.load_or_create_session_keyring()
            self.assertNotEqual(new_key, key)
            self.assertIsNone(auth.verify_session(token, new_key))
            self.assertLessEqual(len(json.loads(path.read_text())), 4096)

    def test_roundtrip(self):
        cookie = auth.sign_session("admin", self.SECRET, ttl_seconds=60)
        self.assertEqual(auth.verify_session(cookie, self.SECRET), "admin")

    def test_wrong_secret_rejected(self):
        cookie = auth.sign_session("admin", self.SECRET, ttl_seconds=60)
        self.assertIsNone(auth.verify_session(cookie, SessionKeyring(SessionKey("kid-a", "other-secret"))))
        self.assertIsNone(auth.verify_session(cookie, SessionKeyring(SessionKey("kid-b", "session-secret"))))

    def test_expired_rejected(self):
        cookie = auth.sign_session("admin", self.SECRET, ttl_seconds=-1)
        self.assertIsNone(auth.verify_session(cookie, self.SECRET))

    def test_tampered_rejected(self):
        cookie = auth.sign_session("admin", self.SECRET, ttl_seconds=60)
        self.assertIsNone(auth.verify_session(cookie + "x", self.SECRET))

    def test_none_rejected(self):
        self.assertIsNone(auth.verify_session(None, self.SECRET))

    def test_token_names_its_version_and_key(self):
        cookie = auth.sign_session("admin", self.SECRET, 60)
        version, kid, user, _, sid, mac = base64.urlsafe_b64decode(cookie).decode().split("|")
        self.assertEqual((version, kid, user, len(sid), len(mac)), ("v2", "kid-a", "admin", 32, 64))

    def test_unversioned_and_wrong_purpose_tokens_rejected(self):
        expiry = str(int(time.time()) + 60)
        secret, sid = b"session-secret", "0" * 32
        def mac(message):
            return hmac.new(secret, message.encode(), hashlib.sha256).hexdigest()
        v1 = f"admin|{expiry}|{sid}"
        v2 = f"v2|kid-a|admin|{expiry}|{sid}"
        session = auth.sign_session("admin", self.SECRET, 60)
        for raw in (
            f"{v1}|{mac('session|' + v1)}",                    # the pre-keyring format, correctly signed
            f"{v2}|{mac('session|' + v2)}",                    # v2 body under the old purpose
            f"{v2}|{mac(v2)}",                                 # no purpose
            f"{v2}|{auth.csrf_token(session, self.SECRET)}",   # a CSRF token as a signature
            f"v3|kid-a|admin|{expiry}|{sid}|{mac('session-v2|' + v2)}",
        ):
            cookie = base64.urlsafe_b64encode(raw.encode()).decode()
            with self.subTest(raw=raw.split("|")[0]):
                self.assertIsNone(auth.verify_session(cookie, self.SECRET))

    def test_malformed_inputs_fail_closed(self):
        malformed = base64.urlsafe_b64encode(f"v2|kid-a|admin|{int(time.time()) + 60}|é".encode()).decode()
        for cookie in (malformed, "é", "\ud800", 42, b"cookie", [], {}, None):
            with self.subTest(cookie=cookie):
                self.assertIsNone(auth.verify_session(cookie, self.SECRET))


class Csrf(unittest.TestCase):
    SECRET = KEYS

    def test_token_verifies(self):
        session = auth.sign_session("admin", self.SECRET, 60)
        token = auth.csrf_token(session, self.SECRET)
        self.assertTrue(auth.verify_csrf(token, session, self.SECRET))

    def test_token_bound_to_session(self):
        s1 = auth.sign_session("admin", self.SECRET, 60)
        s2 = auth.sign_session("admin", self.SECRET, 120)  # different expiry -> different cookie
        self.assertFalse(auth.verify_csrf(auth.csrf_token(s1, self.SECRET), s2, self.SECRET))

    def test_missing_inputs_rejected(self):
        session = auth.sign_session("admin", self.SECRET, 60)
        self.assertFalse(auth.verify_csrf(None, session, self.SECRET))
        self.assertFalse(auth.verify_csrf("tok", None, self.SECRET))

    def test_malformed_inputs_fail_closed(self):
        session = auth.sign_session("admin", self.SECRET, 60)
        for value in ("é", "\ud800", 42, b"token", [], {}, None, ""):
            with self.subTest(value=value):
                self.assertFalse(auth.verify_csrf(value, session, self.SECRET))
                self.assertFalse(auth.verify_csrf("token", value, self.SECRET))
                self.assertFalse(auth.verify_csrf("", value, self.SECRET))

    def test_other_purposes_and_unsigned_sessions_rejected(self):
        session = auth.sign_session("admin", self.SECRET, 60)
        legacy = hmac.new(b"session-secret", ("csrf-v1|" + session).encode(), hashlib.sha256).hexdigest()
        signature = base64.urlsafe_b64decode(session).decode().rsplit("|", 1)[1]
        self.assertFalse(auth.verify_csrf(legacy, session, self.SECRET))
        self.assertFalse(auth.verify_csrf(signature, session, self.SECRET))
        # No token exists for a session this keyring did not sign.
        self.assertEqual(auth.csrf_token("not-a-session", self.SECRET), "")
        self.assertEqual(auth.csrf_token(auth.sign_session("admin", self.SECRET, -1), self.SECRET), "")


if __name__ == "__main__":
    unittest.main()

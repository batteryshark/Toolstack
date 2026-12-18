"""Session key rotation: graceful, hard, and a pre-keyring session.key."""
import json
import os
import stat
import tempfile
import time
import unittest
from unittest.mock import patch

from admin import __main__ as admin_cli
from admin import auth, settings


class Rotation(unittest.TestCase):
    def setUp(self):
        root = tempfile.TemporaryDirectory()
        self.addCleanup(root.cleanup)
        env = patch.dict(os.environ, {"XDG_CONFIG_HOME": root.name, "XDG_STATE_HOME": root.name})
        env.start()
        self.addCleanup(env.stop)
        self.keys = settings.load_or_create_session_keyring()
        self.session = auth.sign_session("admin", self.keys, 3600)
        self.csrf = auth.csrf_token(self.session, self.keys)

    def cli(self, *argv):
        with patch("builtins.print"):
            admin_cli.main(["rotate-session-key", *argv])
        return settings.read_session_keyring()

    def test_keyring_file_is_private_json(self):
        path = settings.session_secret_file()
        self.assertEqual(stat.S_IMODE(path.stat().st_mode), 0o600)
        data = json.loads(path.read_text())
        self.assertEqual(set(data["active"]), {"kid", "secret", "created_at"})
        self.assertIsNone(data["previous"])
        self.assertNotIn(self.keys.active.secret, repr(self.keys))

    def test_graceful_rotation_keeps_sessions_until_the_old_key_expires(self):
        rotated = self.cli("--grace-seconds", "600")
        self.assertNotEqual(rotated.active.kid, self.keys.active.kid)
        self.assertEqual(rotated.previous, self.keys.active)
        # The live session and its CSRF token survive; new sessions use the new key.
        self.assertEqual(auth.verify_session(self.session, rotated), "admin")
        self.assertTrue(auth.verify_csrf(self.csrf, self.session, rotated))
        fresh = auth.sign_session("admin", rotated, 3600)
        self.assertIn(f"|{rotated.active.kid}|", __import__("base64").urlsafe_b64decode(fresh).decode())
        self.assertIsNone(auth.verify_session(fresh, self.keys))
        # The old key stops verifying at its expiry with no further action.
        with patch("time.time", return_value=time.time() + 601):
            expired = settings.read_session_keyring()
            self.assertIsNone(expired.previous)
            self.assertIsNone(auth.verify_session(self.session, expired))
            self.assertFalse(auth.verify_csrf(self.csrf, self.session, expired))
            self.assertEqual(auth.verify_session(fresh, expired), "admin")

    def test_second_rotation_drops_the_oldest_key(self):
        self.cli("--grace-seconds", "600")
        twice = self.cli("--grace-seconds", "600")
        self.assertIsNone(twice.key(self.keys.active.kid))
        self.assertIsNone(auth.verify_session(self.session, twice))

    def test_hard_rotation_logs_everyone_out(self):
        rotated = self.cli("--hard")
        self.assertIsNone(rotated.previous)
        self.assertIsNone(auth.verify_session(self.session, rotated))
        self.assertFalse(auth.verify_csrf(self.csrf, self.session, rotated))

    def test_default_grace_is_twelve_hours_and_flags_are_exclusive(self):
        self.cli()
        previous = json.loads(settings.session_secret_file().read_text())["previous"]
        self.assertAlmostEqual(previous["expires_at"], time.time() + 43200, delta=5)
        with self.assertRaises(SystemExit), patch("sys.stderr"):
            self.cli("--hard", "--grace-seconds", "5")

    def test_pre_keyring_secret_is_never_read_and_only_hard_rotation_replaces_it(self):
        for content in ("raw-legacy-secret-value", "", "{}", '{"active": {"kid": "", "secret": "x"}, "previous": null}'):
            settings._write_private(settings.session_secret_file(), content)
            with self.subTest(content=content):
                with self.assertRaisesRegex(ValueError, "rotate-session-key --hard"):
                    settings.read_session_keyring()
                with self.assertRaises(ValueError):
                    settings.load_or_create_session_keyring()
                with self.assertRaises(ValueError):
                    self.cli("--grace-seconds", "600")
                self.assertEqual(settings.session_secret_file().read_text(), content)
        rotated = self.cli("--hard")
        self.assertEqual(auth.verify_session(auth.sign_session("admin", rotated, 60), rotated), "admin")


if __name__ == "__main__":
    unittest.main()

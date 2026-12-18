"""Vault envelope v2: shape, tamper refusal, and rekey."""
import json
import os
import stat
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from sps import cli
from sps.plugins.localfile import _Vault


class VaultV2(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.dir = Path(temp.name)
        self.path = self.dir / "vault.json"
        self.vault = _Vault.init(self.path, "fake-pass")
        self.vault.set("tool", "field", "fake-value")

    def envelope(self):
        return json.loads(self.path.read_text())

    def test_envelope_names_its_algorithms_and_uses_a_fresh_nonce_per_write(self):
        first = self.envelope()
        self.assertEqual({k: first[k] for k in ("version", "cipher", "kdf", "n", "r", "p")},
                         {"version": 2, "cipher": "aes-256-gcm", "kdf": "scrypt", "n": 65536, "r": 8, "p": 1})
        self.vault.set("tool", "field", "fake-value")
        second = self.envelope()
        self.assertNotEqual(first["nonce"], second["nonce"])
        self.assertNotEqual(first["ciphertext"], second["ciphertext"])
        self.assertNotIn("fake-value", self.path.read_text())

    def test_any_changed_envelope_field_is_refused(self):
        sealed = self.envelope()
        other = _Vault.init(self.dir / "other.json", "fake-pass")
        other.set("tool", "field", "fake-value")
        donor = json.loads((self.dir / "other.json").read_text())
        for field in ("salt", "nonce", "ciphertext"):
            self.path.write_text(json.dumps({**sealed, field: donor[field]}))
            with self.assertRaisesRegex(RuntimeError, "corrupted/tampered|parameters changed"):
                self.vault.get("tool", "field")
        for change in ({"cipher": "aes-128-cbc"}, {"kdf": "pbkdf2"}, {"version": 3}):
            self.path.write_text(json.dumps({**sealed, **change}))
            with self.assertRaisesRegex(RuntimeError, "unsupported envelope"):
                _Vault(self.path, "fake-pass")

    def test_rekey_changes_passphrase_and_salt_and_keeps_a_private_backup(self):
        before = self.envelope()
        backup = self.dir / "backup.json"
        self.vault.rekey("fake-new-pass", backup=backup)
        after = self.envelope()
        self.assertNotEqual(before["salt"], after["salt"])
        self.assertEqual(json.loads(backup.read_text()), before)
        self.assertEqual(stat.S_IMODE(backup.stat().st_mode), 0o600)
        self.assertEqual(self.vault.get("tool", "field"), "fake-value")
        self.assertEqual(_Vault(self.path, "fake-new-pass").get("tool", "field"), "fake-value")
        with self.assertRaisesRegex(RuntimeError, "wrong passphrase"):
            _Vault(self.path, "fake-pass")
        # An earlier backup is never overwritten, and the vault is left alone.
        with self.assertRaises(FileExistsError):
            self.vault.rekey("fake-third-pass", backup=backup)
        self.assertEqual(self.envelope(), after)

    def test_failed_rekey_write_leaves_the_vault_readable(self):
        before = self.envelope()
        with mock.patch("sps.plugins.localfile.atomic_write", side_effect=OSError("fake")):
            with self.assertRaises(OSError):
                self.vault.rekey("fake-new-pass")
        self.assertEqual(self.envelope(), before)
        self.assertEqual(self.vault.get("tool", "field"), "fake-value")

    def test_rekey_vault_command(self):
        config = self.dir / "sps.env"
        config.write_text('SP_HOST="127.0.0.1"\nSP_PORT="8743"\nSP_SECRET="fake"\nSP_PLUGIN="localfile"\n'
                          f'[localfile]\nVAULT_FILE={json.dumps(str(self.path))}\n')
        config.chmod(0o600)
        env = {"SP_VAULT_PASSPHRASE": "fake-pass", "SP_VAULT_PASSPHRASE_NEW": "fake-new-pass"}
        with mock.patch.dict(os.environ, env, clear=True), \
                mock.patch("sys.argv", ["sps", "rekey-vault", "--config", str(config)]), \
                mock.patch("builtins.print"):
            cli.main()
        self.assertEqual(_Vault(self.path, "fake-new-pass").get("tool", "field"), "fake-value")


if __name__ == "__main__":
    unittest.main()

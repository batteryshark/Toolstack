"""A real version 1 (Fernet) vault, written by Toolstack 0.1.0 with cryptography
45.0.7, converts once through the offline script and is refused everywhere else.
The fixture is frozen: no current code can produce that format again."""
import json
import os
import stat
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

from sps.plugins.localfile import _Vault

ROOT = Path(__file__).resolve().parents[2]
SCRIPT = ROOT / "scripts" / "migrate_vault_v1_to_v2.py"
PASSPHRASE = "fake-compatibility-passphrase"


class VaultV1Migration(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.path = Path(temp.name) / "vault.json"
        self.backup = Path(temp.name) / "vault.v1.bak.json"
        self.fixture = Path(__file__).with_name("vault-45.0.7.json").read_bytes()
        self.path.write_bytes(self.fixture)
        self.path.chmod(0o600)

    def migrate(self, passphrase=PASSPHRASE):
        env = {**os.environ, "SP_VAULT_PASSPHRASE": passphrase}
        env.pop("SP_VAULT_PASSPHRASE_FILE", None)
        return subprocess.run([sys.executable, str(SCRIPT), "--vault", str(self.path), "--backup", str(self.backup)],
                              env=env, capture_output=True, text=True)

    def test_runtime_refuses_v1_and_names_the_script(self):
        with self.assertRaisesRegex(RuntimeError, "migrate_vault_v1_to_v2.py"):
            _Vault(self.path, PASSPHRASE)
        self.assertEqual(self.path.read_bytes(), self.fixture)

    def test_one_shot_migration_then_runtime_reads_writes_and_reopens(self):
        done = self.migrate()
        self.assertEqual(done.returncode, 0, done.stderr)
        self.assertNotIn(PASSPHRASE, done.stdout + done.stderr)
        envelope = json.loads(self.path.read_text())
        self.assertEqual({k: envelope[k] for k in ("version", "cipher", "kdf", "n", "r", "p")},
                         {"version": 2, "cipher": "aes-256-gcm", "kdf": "scrypt", "n": 65536, "r": 8, "p": 1})
        self.assertNotEqual(envelope["salt"], json.loads(self.fixture)["salt"])
        self.assertEqual(self.backup.read_bytes(), self.fixture)
        for path in (self.path, self.backup):
            self.assertEqual(stat.S_IMODE(path.stat().st_mode), 0o600)
        vault = _Vault(self.path, PASSPHRASE)
        self.assertEqual(vault.get("fake-tool", "token"), "fake-old-value")
        self.assertEqual(vault.get("fake-tool", "retained"), "fake-retained")
        vault.set("fake-tool", "token", "fake-updated-value")
        reopened = _Vault(self.path, PASSPHRASE)
        self.assertEqual(reopened.get("fake-tool", "token"), "fake-updated-value")
        self.assertEqual(reopened.get("fake-tool", "retained"), "fake-retained")
        # Rerunning is a no-op and does not touch the backup.
        migrated = self.path.read_bytes()
        again = self.migrate()
        self.assertEqual(again.returncode, 0, again.stderr)
        self.assertIn("already version 2", again.stdout)
        self.assertEqual(self.path.read_bytes(), migrated)

    def test_wrong_passphrase_or_existing_backup_changes_nothing(self):
        wrong = self.migrate("fake-wrong-passphrase")
        self.assertNotEqual(wrong.returncode, 0)
        self.assertFalse(self.backup.exists())
        self.assertEqual(self.path.read_bytes(), self.fixture)
        self.backup.write_text("fake earlier backup")
        self.backup.chmod(0o600)
        blocked = self.migrate()
        self.assertNotEqual(blocked.returncode, 0)
        self.assertEqual(self.backup.read_text(), "fake earlier backup")
        self.assertEqual(self.path.read_bytes(), self.fixture)


if __name__ == "__main__":
    unittest.main()

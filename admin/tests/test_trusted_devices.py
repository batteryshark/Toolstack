"""The operator commands that decide whose Nod approvals count."""

import contextlib
import io
import os
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from admin import __main__ as admin_cli
from broker.nod_signature import Unproven, load_devices, save_devices


def device(name):
    return {"name": name, "user_id": "owner", "device_id": f"id-{name}", "key_id": "k", "public_key": "p"}


class TrustedDevices(unittest.TestCase):
    def setUp(self):
        root = tempfile.TemporaryDirectory()
        self.addCleanup(root.cleanup)
        env = patch.dict(os.environ, {"XDG_CONFIG_HOME": root.name, "XDG_STATE_HOME": root.name})
        env.start()
        self.addCleanup(env.stop)
        self.path = Path(root.name) / "toolstack" / "broker" / "nod-devices.json"

    def run_cli(self, *argv):
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            admin_cli.main(list(argv))
        return out.getvalue()

    def test_list_and_forget(self):
        self.assertEqual(self.run_cli("trusted-devices"), "")
        save_devices(self.path, [device("iphone"), device("mac")])
        self.assertEqual(len(self.run_cli("trusted-devices").splitlines()), 2)
        self.run_cli("forget-device", "iphone")
        self.assertEqual(load_devices(self.path), [device("mac")])
        with self.assertRaisesRegex(SystemExit, "no trusted device is called iphone"):
            self.run_cli("forget-device", "iphone")

    def test_trust_needs_nod_and_a_plain_name(self):
        with self.assertRaisesRegex(SystemExit, "Nod URL"):
            self.run_cli("trust-device", "iphone")
        with contextlib.redirect_stderr(io.StringIO()), self.assertRaises(SystemExit):
            self.run_cli("trust-device", "my\nphone")

    def test_the_terminal_shows_the_code_to_type_and_who_is_trusted_now(self):
        asked = {}

        class Surface:
            def trust(self, name, code):
                asked.update(name=name, code=code)
                return device(name)

        with patch.object(admin_cli, "_surface", Surface):
            said = self.run_cli("trust-device", "iphone")
        self.assertRegex(asked["code"], r"^[0-9]{6}$")
        self.assertIn(asked["code"], said)
        self.assertIn("user owner, device id-iphone", said)
        Surface.trust = lambda *_: (_ for _ in ()).throw(Unproven("the card was rejected"))
        with patch.object(admin_cli, "_surface", Surface), self.assertRaisesRegex(SystemExit, "not trusted: the card was rejected"):
            self.run_cli("trust-device", "iphone")


if __name__ == "__main__":
    unittest.main()

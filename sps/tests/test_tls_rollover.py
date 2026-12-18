"""Certificate and SP_SECRET rollover against a real TLS listener."""
import json
import os
import ssl
import tempfile
import threading
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest import mock

from sps import cli, handlers, tls
from sps.client import SPSClient, TransportError
from sps.config import load_config
from sps.server import build_server
from sps.store import ToolRegistrationStore


class Rollover(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.dir = Path(temp.name)
        self.cert, self.key, self.ca = (str(self.dir / name) for name in ("sps.crt", "sps.key", "sps-ca.crt"))
        self.config = self.dir / "sps.env"
        self.config.write_text(
            'SP_HOST="127.0.0.1"\nSP_PORT="8743"\nSP_SECRET="fake-sp"\nSP_PLUGIN="localfile"\n'
            f'SP_TLS_CERT={json.dumps(self.cert)}\nSP_TLS_KEY={json.dumps(self.key)}\n'
            f'SP_TLS_CA={json.dumps(self.ca)}\nSP_TLS_KEY_TYPE="rsa-3072"\nSP_TLS_DAYS=30\n')
        self.config.chmod(0o600)
        self.sps("regen-tls")

    def sps(self, *argv):
        with mock.patch("sys.argv", ["sps", argv[0], "--config", str(self.config), *argv[1:]]), \
                mock.patch("builtins.print"):
            cli.main()

    def serve(self):
        ctx = SimpleNamespace(config=load_config(self.config), store=ToolRegistrationStore(),
                              audit=mock.Mock(), plugin=mock.Mock(), boot_id="fake-boot")
        server = build_server(ctx, port=0, ssl_ctx=tls.build_server_ssl_context(self.cert, self.key))
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        def stop():
            server.shutdown()
            server.server_close()
            thread.join(timeout=5)
        self.addCleanup(stop)
        return server.server_address[1], stop

    def key_algorithm(self):
        import subprocess
        return subprocess.run(["openssl", "x509", "-in", self.cert, "-noout", "-text"],
                              check=True, capture_output=True, text=True).stdout

    def test_config_defaults_apply_and_flags_override(self):
        self.assertIn("3072 bit", self.key_algorithm())
        self.assertLess(tls.cert_expiry_epoch(self.cert) - __import__("time").time(), 31 * 86400)
        self.sps("regen-tls", "--key-type", "ecdsa-p256", "--days", "365")
        self.assertIn("id-ecPublicKey", self.key_algorithm())
        self.assertEqual(len(tls.read_pem_certs(self.ca)), 1)
        self.assertEqual(os.stat(self.key).st_mode & 0o777, 0o600)

    def test_negotiates_tls13_and_refuses_tls12(self):
        port, _ = self.serve()
        self.assertEqual(SPSClient("127.0.0.1", port, ca_file=self.ca).ping()["status"], "ok")
        old = ssl.create_default_context(cafile=self.ca)
        old.maximum_version = ssl.TLSVersion.TLSv1_2
        import socket
        with socket.create_connection(("127.0.0.1", port)) as raw:
            with self.assertRaises(ssl.SSLError):
                old.wrap_socket(raw, server_hostname="127.0.0.1")
        new = ssl.create_default_context(cafile=self.ca)
        with socket.create_connection(("127.0.0.1", port)) as raw, \
                new.wrap_socket(raw, server_hostname="127.0.0.1") as wrapped:
            self.assertEqual(wrapped.version(), "TLSv1.3")
        self.assertEqual(tls.build_client_ssl_context().minimum_version, ssl.TLSVersion.TLSv1_3)

    def test_running_client_survives_stage_promote_prune(self):
        port, stop = self.serve()
        client = SPSClient("127.0.0.1", port, ca_file=self.ca)
        self.assertEqual(client.ping()["status"], "ok")

        self.sps("tls-stage", "--key-type", "ecdsa-p256", "--days", "365")
        self.assertEqual(len(tls.read_pem_certs(self.ca)), 2)
        self.assertEqual(client.ping()["status"], "ok")   # old cert, bundle trusts both

        self.sps("tls-promote")
        self.assertFalse(os.path.exists(self.cert + ".next"))
        stop()
        port, _ = self.serve()                              # SPS restart on the new cert
        client.port = port
        self.assertEqual(client.ping()["status"], "ok")   # same client object, no restart
        self.assertIn("id-ecPublicKey", self.key_algorithm())

        self.sps("tls-prune-ca")
        self.assertEqual(tls.read_pem_certs(self.ca), tls.read_pem_certs(self.cert))
        self.assertEqual(client.ping()["status"], "ok")

    def test_hard_regen_breaks_a_client_holding_the_old_bundle(self):
        stale = str(self.dir / "stale-ca.crt")
        Path(stale).write_bytes(Path(self.ca).read_bytes())
        self.sps("regen-tls")
        port, _ = self.serve()
        with self.assertRaises(TransportError):
            SPSClient("127.0.0.1", port, ca_file=stale).ping()
        self.assertEqual(SPSClient("127.0.0.1", port, ca_file=self.ca).ping()["status"], "ok")

    def test_promote_without_stage_and_empty_bundle_are_refused(self):
        with self.assertRaises(SystemExit):
            self.sps("tls-promote")
        with self.assertRaises(ValueError):
            tls.write_ca_bundle(self.ca, [])
        with self.assertRaises(ValueError):
            tls.generate_self_signed(self.cert, self.key, "/CN=x", key_type="rsa-2048")

    def test_previous_sp_secret_is_accepted_only_while_configured(self):
        def ctx(previous):
            return SimpleNamespace(config=SimpleNamespace(sp_secret="fake-new", sp_secret_previous=previous))
        handlers.check_sp(ctx("fake-old"), {"spsecret": "fake-new"})
        handlers.check_sp(ctx("fake-old"), {"spsecret": "fake-old"})
        for previous, offered in (("", "fake-old"), ("", ""), ("fake-old", "fake-other")):
            with self.assertRaises(handlers.AuthError):
                handlers.check_sp(ctx(previous), {"spsecret": offered})
        self.config.write_text(self.config.read_text() + 'SP_SECRET_PREVIOUS="fake-old"\n')
        self.assertEqual(load_config(self.config).sp_secret_previous, "fake-old")
        self.assertNotIn("fake-old", repr(load_config(self.config)))


if __name__ == "__main__":
    unittest.main()

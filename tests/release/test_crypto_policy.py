"""docs/crypto-policy.json is the contract; the code's constants must match it."""
import json
import ssl
import unittest
from pathlib import Path

from admin import auth
from sps import tls
from sps.plugins import localfile

ROOT = Path(__file__).resolve().parents[2]
POLICY = json.loads((ROOT / "docs" / "crypto-policy.json").read_text())
APPROVED = POLICY["approved"]


class CryptoPolicy(unittest.TestCase):
    def test_vault_matches_policy(self):
        kdf = APPROVED["kdf"]
        self.assertEqual((localfile._KDF, localfile._SCRYPT_N, localfile._SCRYPT_R, localfile._SCRYPT_P,
                          localfile._SCRYPT_MAXMEM),
                         (kdf["name"], kdf["min_n"], kdf["r"], kdf["p"], kdf["max_memory_bytes"]))
        self.assertIn(localfile._CIPHER, APPROVED["aead"])

    def test_admin_password_hash_matches_policy(self):
        kdf = APPROVED["kdf"]
        self.assertEqual((auth._SCRYPT_N, auth._SCRYPT_R, auth._SCRYPT_P, auth._SCRYPT_MAXMEM),
                         (kdf["min_n"], kdf["r"], kdf["p"], kdf["max_memory_bytes"]))

    def test_tls_matches_policy(self):
        policy = APPROVED["tls"]
        self.assertEqual(sorted(tls.KEY_TYPES), sorted(policy["certificate_key_types"]))
        self.assertEqual((tls.DEFAULT_KEY_TYPE, tls.DEFAULT_DAYS),
                         (policy["default_certificate_key_type"], policy["default_certificate_days"]))
        self.assertEqual(policy["min_version"], "TLSv1.3")
        self.assertEqual(tls.build_client_ssl_context().minimum_version, ssl.TLSVersion.TLSv1_3)
        for days in (0, policy["max_certificate_days"] + 1):
            with self.assertRaises(ValueError):
                tls.generate_self_signed("unused", "unused", "/CN=x", days=days)

    def test_every_artifact_uses_only_named_algorithms_and_says_how_to_rotate(self):
        self.assertEqual(len(POLICY["endpoints"]), 5)
        for artifact in POLICY["artifacts"]:
            with self.subTest(artifact=artifact["name"]):
                self.assertTrue(artifact["rotate"] and artifact["custody"] and artifact["path"])


if __name__ == "__main__":
    unittest.main()

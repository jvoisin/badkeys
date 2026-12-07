import contextlib
import io
import json
import subprocess
import unittest
from unittest.mock import patch

from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

from check_gpg_keyring import PublicKey, check_key, main, parse_keys


class TestGpgKeyring(unittest.TestCase):
    def test_primary_subkeys_and_nonrsa_parameters(self):
        listing = "\n".join([
            "pub:u:2048:1:keyid::::::::::::",
            "fpr:::::::::PRIMARY:",
            "pkd:0:17:010001:",
            "pkd:1:5:11:",
            "uid:r::::::::Revoked user:",
            "sub:r:2048:17:subkey::::::::::::",
            "fpr:::::::::SUBKEY:",
            "pkd:0:5:17:",
            "pkd:1:3:05:",
            "pkd:2:2:02:",
            "pkd:3:3:04:",
        ])
        keys = parse_keys(listing)
        self.assertEqual(len(keys), 2)
        self.assertEqual(keys[1].primary_fingerprint, "PRIMARY")
        with patch("check_gpg_keyring.checkrsa", return_value={}) as rsa_check, \
             patch("check_gpg_keyring.checkdsa", return_value={}) as dsa_check:
            check_key(keys[0], ["blocklist"])
            check_key(keys[1], ["blocklist"])
        rsa_check.assert_called_once_with(65537, e=17, checks=["blocklist"])
        dsa_check.assert_called_once_with(4, p=23, checks=["blocklist"])

    def test_ec_and_25519_blocklist_values(self):
        public = ec.generate_private_key(ec.SECP256R1()).public_key()
        point = public.public_bytes(Encoding.X962, PublicFormat.UncompressedPoint)
        cases = [
            (18, "nistp256", point, public.public_numbers().x),
            (19, "nistp256", point, public.public_numbers().x),
            (18, "cv25519", b"\x40" + bytes(range(32)), int.from_bytes(bytes(range(32)), "big")),
            (22, "ed25519", b"\x40" + bytes(range(32)), int.from_bytes(bytes(range(32)), "big")),
        ]
        for algorithm, curve, encoded, expected in cases:
            with self.subTest(algorithm=algorithm, curve=curve), \
                 patch("check_gpg_keyring.checkall", return_value={}) as check:
                key = PublicKey("sub", algorithm, curve, fingerprint="FPR",
                                parameters={1: encoded})
                self.assertEqual(check_key(key, ["blocklist"])["type"], "ec")
                check.assert_called_once_with(expected, checks=["blocklist"])

    def test_elgamal_is_not_treated_as_rsa(self):
        key = PublicKey("sub", 16, "", fingerprint="FPR", parameters={2: b"\x07"})
        with patch("check_gpg_keyring.checkall", return_value={}) as check:
            self.assertEqual(check_key(key, ["blocklist"])["type"], "elgamal")
            check.assert_called_once_with(7, checks=["blocklist"])

    def test_unscanned_keys_are_explicit(self):
        cases = [
            (PublicKey("sub", 99, "", fingerprint="FPR"), "unsupported"),
            (PublicKey("sub", 19, "unknown", fingerprint="FPR", parameters={1: b""}),
             "unsupported"),
            (PublicKey("pub", 1, "", fingerprint="FPR"), "unparseable"),
            (PublicKey("sub", 22, "ed25519", fingerprint="FPR", parameters={1: b"\x40"}),
             "unparseable"),
        ]
        for key, expected in cases:
            with self.subTest(algorithm=key.algorithm, curve=key.curve):
                result = check_key(key, [])
                self.assertEqual(result["type"], expected)
                self.assertTrue(result["reason"])

    def test_malformed_parameter_does_not_hide_other_keys(self):
        keys = parse_keys("\n".join([
            "pub:u:2048:1:id:",
            "fpr:::::::::BAD:",
            "pkd:0:10:NOTHEX:",
            "sub:u:2048:16:id:",
            "fpr:::::::::GOOD:",
            "pkd:2:3:07:",
        ]))
        self.assertEqual(check_key(keys[0], [])["type"], "unparseable")
        self.assertEqual(check_key(keys[1], [])["type"], "elgamal")

    def test_cli_combines_findings_and_unscanned_status(self):
        listing = "\n".join([
            "pub:u:2048:1:id:",
            "fpr:::::::::PRIMARY:",
            "pkd:0:5:17:",
            "pkd:1:2:03:",
            "sub:u:255:99:id:",
            "fpr:::::::::SUBKEY:",
        ])
        stdout = io.StringIO()
        stderr = io.StringIO()
        with patch("sys.argv", ["check_gpg_keyring.py"]), \
             patch("check_gpg_keyring.subprocess.run",
                   return_value=subprocess.CompletedProcess([], 0, stdout=listing)), \
             patch("check_gpg_keyring.checkrsa", return_value={"example": {"detected": True}}), \
             contextlib.redirect_stdout(stdout), contextlib.redirect_stderr(stderr):
            self.assertEqual(main(), 6)
        records = [json.loads(line) for line in stdout.getvalue().splitlines()]
        self.assertIn("example", records[0]["results"])
        self.assertEqual(records[1]["type"], "unsupported")
        self.assertIn("2 keys: 1 checked, 1 unscanned", stderr.getvalue())

    def test_gpg_failure_is_not_reported_as_empty_success(self):
        with patch("sys.argv", ["check_gpg_keyring.py"]), \
             patch("check_gpg_keyring.subprocess.run",
                   side_effect=subprocess.CalledProcessError(2, ["gpg"])), \
             contextlib.redirect_stderr(io.StringIO()) as stderr:
            self.assertEqual(main(), 1)
        self.assertIn("Cannot list GnuPG public keys", stderr.getvalue())


if __name__ == "__main__":
    unittest.main()

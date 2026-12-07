import base64
import hashlib
import io
import json
import pathlib
import unittest
from contextlib import redirect_stderr, redirect_stdout
from unittest.mock import patch

import badkeys
from badkeys import runcli, utils

DATA = pathlib.Path(__file__).with_name("data")
FINGERPRINTS = [
    "2469AB00D369C5AE496980FD56B377E8D45B5F6E",
    "7F4FA68B9B9F2F94D84849079832C9391388E133",
    "2731AC3F5ED00853D542A90F79EEA51BA2D24E12",
]


def _packet(tag, body):
    return bytes([0xc0 | tag, 255]) + len(body).to_bytes(4, "big") + body


def _keybox_blob(data, version=1):
    key_info_size = 28 if version == 1 else 56
    metadata = b"\x00\x01" + key_info_size.to_bytes(2, "big") + b"\x00" * key_info_size
    metadata += b"\x00\x00\x00\x00\x00\x0c\x00\x00\x00\x04" + b"\x00" * 20
    offset = 16 + len(metadata)
    blob = bytearray(b"\x00" * 4 + bytes([2, version, 0, 0]))
    blob.extend(offset.to_bytes(4, "big") + len(data).to_bytes(4, "big") + metadata)
    blob.extend(data)
    blob[:4] = (len(blob) + 20).to_bytes(4, "big")
    return bytes(blob) + hashlib.sha1(blob, usedforsecurity=False).digest()


class TestOpenPgp(unittest.TestCase):

    def test_rsa_encrypt_or_sign(self):
        key = """\
-----BEGIN PGP PUBLIC KEY BLOCK-----

xg4EAAAAAAEAEQEAAQAFEQ==
-----END PGP PUBLIC KEY BLOCK-----
"""
        self.assertEqual(badkeys.detectandcheck(key, checks=[])["type"], "rsa")

    def test_rsa_encrypt_only(self):
        key = """\
-----BEGIN PGP PUBLIC KEY BLOCK-----

xg4EAAAAAAIAEQEAAQAFEQ==
-----END PGP PUBLIC KEY BLOCK-----
"""
        self.assertEqual(badkeys.detectandcheck(key, checks=[])["type"], "rsa")

    def test_rsa_sign_only(self):
        key = """\
-----BEGIN PGP PUBLIC KEY BLOCK-----

xg4EAAAAAAMAEQEAAQAFEQ==
-----END PGP PUBLIC KEY BLOCK-----
"""
        self.assertEqual(badkeys.detectandcheck(key, checks=[])["type"], "rsa")

    def test_dsa(self):
        key = """\
-----BEGIN PGP PUBLIC KEY BLOCK-----

xhIEAAAAABEABRcAAwUAAgIAAwQ=
-----END PGP PUBLIC KEY BLOCK-----
"""
        self.assertEqual(badkeys.detectandcheck(key, checks=[])["type"], "dsa")

    def test_elgamal_encrypt_only(self):
        key = """\
-----BEGIN PGP PUBLIC KEY BLOCK-----

xg8EAAAAABAABRcAAgIAAwQ=
-----END PGP PUBLIC KEY BLOCK-----
"""
        self.assertEqual(badkeys.detectandcheck(key, checks=[])["type"], "dh")

    def test_elgamal_encrypt_or_sign(self):
        key = """\
-----BEGIN PGP PUBLIC KEY BLOCK-----

xg8EAAAAABQABRcAAgIAAwQ=
-----END PGP PUBLIC KEY BLOCK-----
"""
        self.assertEqual(badkeys.detectandcheck(key, checks=[])["type"], "dh")

    def test_ecdsa(self):
        key = """\
-----BEGIN PGP PUBLIC KEY BLOCK-----

xlIEAAAAABMIKoZIzj0DAQcCAwQBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEB
AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEB
-----END PGP PUBLIC KEY BLOCK-----
"""
        result = badkeys.detectandcheck(key, checks=[])
        self.assertEqual(result["type"], "ec")
        self.assertEqual(result["curve"], "p256")

    def test_ecdh(self):
        body = bytes.fromhex("0400000000120a2b060104019755010501010740")
        key = _packet(6, body + bytes(range(32)) + b"\x03\x01\x08\x07")
        result = badkeys.detectandcheck(key, checks=[])
        self.assertEqual(result["type"], "ec")
        self.assertEqual(result["curve"], "curve25519")

    def test_eddsa(self):
        key = """\
-----BEGIN PGP PUBLIC KEY BLOCK-----

xjMEAAAAABYJKwYBBAHaRw8BAQdAAAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBka
GxwdHh8=
-----END PGP PUBLIC KEY BLOCK-----
"""
        result = badkeys.detectandcheck(key, checks=[])
        self.assertEqual(result["type"], "ec")
        self.assertEqual(result["curve"], "ed25519")

    def test_binary_public_key(self):
        packet = bytes.fromhex("c60e0400000000010011010001000511")
        result = badkeys.detectandcheck(packet, checks=[])
        self.assertEqual(result["type"], "rsa")
        self.assertEqual(result["n"], 65537)
        self.assertEqual(result["e"], 17)
        self.assertEqual(result["results"], {})

    def test_armored_rsa_small_factor_key(self):
        key = """\
-----BEGIN PGP PUBLIC KEY BLOCK-----

xsFNBAAAAAABEADSoSgvu/yyv1nxExKCPUvAZBtfhiKs8YpIcXOSjj8f+eJgkvnd
wMTSYsG6xQx8JPdBEzZAdb4CztZy1KGVW32bpdzCTAGvG24/GEL0dmfqAqb6kj3S
L16Qsv0v2CZuyJU7jGnzgublvwYYBmakYVJmlEBGzaHWBFdpuDqBsPU8pMwcewXO
CkPCFVCetNnVBcZiMST7f3jN1k5gX+nBpKCWnxU5xoAqXC4kR8fAnqjxaLG93CDC
ebFR/cIub6cpvpCG7UgNgUjADmxHmIimkn06Q+A9RqTKAtmhr2/XvMY6BnGF2iUE
RZcFkdFUOyCsGKK/xuogt9b2tXepw3QV3Z6J2nUo1bQtna8fmg9i0P3oeiM5YP+t
rbkDHYtPwWTmRy0WwmQxQYgy3DV4KOIT49ApgcyHJucjVaThWMYibvL92Uvh+N5G
+oUp5kAHXZLUCdkVJdPfoYb/3rsi1JoO4I+IxCd2ub2gG6DSyPI7r4Jdfz2sgR43
TBzIdke6Im/tM6iK4iCTevpQooiwXnuaTRiC1Y29RCllT0qSqHPSmHBY2oDF216+
TPmRDV6uOsLAnM1r/1uV2vM10KxmWN+YmFjSV9sAUMwU8GtmqQvi56lSJipNv+B/
nF/rVZiQY1VIIXm/gVyQvn5qCYiAyEO8S35LYEYO32zPTMKde0OJ0qfHJwARAQAB
-----END PGP PUBLIC KEY BLOCK-----
"""
        result = badkeys.detectandcheck(key, checks=["smallfactors"])
        self.assertEqual(result["results"]["smallfactors"]["subtest"], "valid")

    def test_armored_rsa_fermat_key(self):
        key = """\
-----BEGIN PGP PUBLIC KEY BLOCK-----

xsBNBAAAAAABCACQZtO2hKs4mavC70VXcDfEN/E2fcSdI73gz35AgveomOMgyHfT
GsB2trlmxeOEmtECkjRf6oCu9NBW/r+f1ioSgA+YXufjrInVO1gRMXMYKOqTWwNn
ytUSerhvE8eTQRBwWJAifqLBM86N6J0PZYpQ0hV4lYj/ZfwyzchN234/iNXQNV4D
qt1HfUKUb4caizU51MD7yczAMh3SMD8q/ww48UEt/bin04Hx/Nc/ZSejQJJKtkuS
0kKi45w/MaAEHmxlkUfGmyt/vq4k1QsGuML09vHHeiCkZXLUvkIL2/yqTcvjipCm
LiD88L3BY2wr40+v+2Krj5Le4Hfr1h7Wf7TLABEBAAE=
-----END PGP PUBLIC KEY BLOCK-----
"""
        result = badkeys.detectandcheck(key, checks=["fermat"])
        self.assertEqual(result["bits"], 2048)
        self.assertEqual(result["n"], result["results"]["fermat"]["p"] *
                         result["results"]["fermat"]["q"])

    def test_armored_nonvulnerable_rsa_key(self):
        key = """\
-----BEGIN PGP PUBLIC KEY BLOCK-----

xsBNBAAAAAABCADf7ufedVWdxmQzblF02Sca4B+QozBxhpapAY3gLTXMZCWkm8OZ
cN1Uz5g2LilnBEAKzbVX6HosvLuaJ5gJZnL01X8B+Oi/FkQiesJfefIeAHG1hpX5
u1qMXMUThPc8m+4TmFzorH8prBTU28T6S9ACKsYNxVB7nTSsRx4+B17MGH3BIDTK
T+o9tzyGCtHrPbnlEah3MuAmLq/u5pd29CWEO4jCMhMhx1qSykhfT3F0IjUjMuQR
0dd2viC61Hz8PRShHdFJ+JYvBzgBx0Aa8nRfQcre0JrA8XEahTdiQsg4hrRdgdOU
iq4PKrdZrEgmMz+0NFiUFtiXVQX6odzLgEONABEBAAE=
-----END PGP PUBLIC KEY BLOCK-----
"""
        result = badkeys.detectandcheck(key, checks=["smallfactors", "fermat"])
        self.assertEqual(result["type"], "rsa")
        self.assertFalse(result["results"])

    def test_private_keys_are_unsupported(self):
        key = """\
-----BEGIN PGP PRIVATE KEY BLOCK-----

AA==
-----END PGP PRIVATE KEY BLOCK-----
"""
        self.assertEqual(badkeys.detectandcheck(key)["type"], "unsupported")

    def test_keybox_is_unsupported(self):
        self.assertEqual(badkeys.detectandcheck(b"KBXf").get("type"), "unsupported")

    def test_malformed_packet_is_unparseable(self):
        result = badkeys.detectandcheck(b"\xc6\x05\x04", checks=[])
        self.assertEqual(result["type"], "unparseable")


class TestOpenPgpKeyring(unittest.TestCase):
    def test_native_keyrings(self):
        for suffix in ("gpg", "kbx"):
            with self.subTest(format=suffix):
                result = badkeys.detectandcheck(
                    (DATA / f"openpgp-keyring.{suffix}").read_bytes(), checks=[])
                self.assertEqual(result["type"], "hybrid")
                keys = result["results"]
                self.assertEqual([key["type"] for key in keys], ["rsa", "ec", "rsa"])
                self.assertEqual([key["kind"] for key in keys], ["pub", "sub", "pub"])
                self.assertEqual([key["fingerprint"] for key in keys], FINGERPRINTS)
                self.assertEqual([key["primary_fingerprint"] for key in keys],
                                 [FINGERPRINTS[0], FINGERPRINTS[0], FINGERPRINTS[2]])
                self.assertEqual(keys[1]["curve"], "curve25519")

    def test_v3_fingerprint_and_checks(self):
        body = bytes.fromhex("0300000000000001000511000203")
        result = badkeys.detectandcheck(_packet(6, body), checks=[])
        self.assertEqual(result["type"], "rsa")
        expected = hashlib.md5(b"\x11\x03", usedforsecurity=False).hexdigest().upper()
        self.assertEqual(result["fingerprint"], expected)

    def test_malformed_key_retains_fingerprint_without_key_parameters(self):
        bodies = [
            bytes.fromhex("030000000000000100051100020300"),
            bytes.fromhex("04000000000100051100020300"),
        ]
        for body in bodies:
            with self.subTest(version=body[0]):
                result = badkeys.detectandcheck(_packet(6, body), checks=[])
                self.assertEqual(result["type"], "unparseable")
                self.assertIn("fingerprint", result)
                self.assertNotIn("n", result)
                self.assertNotIn("e", result)

    def test_malformed_key_does_not_hide_siblings(self):
        good = bytes.fromhex("0400000000010011010001000511")
        data = _packet(6, b"\x04") + _packet(6, good) + _packet(14, good) + b"\xc6\x05\x04"
        result = badkeys.detectandcheck(data, checks=[])
        self.assertEqual([key["type"] for key in result["results"]],
                         ["unparseable", "rsa", "rsa", "unparseable"])

    def test_keybox_errors_preserve_other_blobs(self):
        header = (DATA / "openpgp-keyring.kbx").read_bytes()[:32]
        packet = _packet(6, bytes.fromhex("0400000000010011010001000511"))
        good = _keybox_blob(packet)
        bad_checksum = good[:-1] + bytes([good[-1] ^ 1])
        bad_offset = bytearray(good[:-20])
        bad_offset[8:12] = len(good).to_bytes(4, "big")
        bad_offset = bytes(bad_offset) + hashlib.sha1(bad_offset, usedforsecurity=False).digest()
        unsupported = b"\x00\x00\x00\x06\x03\x01"
        unknown_version = good[:5] + b"\xff" + good[6:]
        invalid_metadata = bytearray(good[:-20])
        invalid_metadata[16:18] = b"\x00\x00"
        invalid_metadata = (bytes(invalid_metadata)
                            + hashlib.sha1(invalid_metadata, usedforsecurity=False).digest())
        for bad, expected in [(bad_checksum, "unparseable"), (bad_offset, "unparseable"),
                              (invalid_metadata, "unparseable"),
                              (b"\x00\x00\x00\x05\x02", "unparseable"),
                              (unsupported, "unsupported"), (unknown_version, "unsupported")]:
            with self.subTest(blob=bad):
                result = badkeys.detectandcheck(header + bad + good, checks=[])
                self.assertEqual([key["type"] for key in result["results"]], [expected, "rsa"])

    def test_keybox_framing_and_empty_ring(self):
        header = (DATA / "openpgp-keyring.kbx").read_bytes()[:32]
        self.assertEqual(badkeys.detectandcheck(header, checks=[])["type"], "notfound")
        deleted = b"\x00\x00\x00\x05\x00"
        self.assertEqual(badkeys.detectandcheck(header + deleted, checks=[])["type"], "notfound")
        for data in [header[:12], header + b"\x00\x00",
                     header + b"\x00\x00\x00\x00", header + b"\x00\x00\xff\xff\x02"]:
            with self.subTest(data=data):
                self.assertEqual(badkeys.detectandcheck(data, checks=[])["type"], "unparseable")

    def test_keybox_v2_and_legacy_checksum(self):
        header = (DATA / "openpgp-keyring.kbx").read_bytes()[:32]
        packet = _packet(6, bytes.fromhex("0400000000010011010001000511"))
        blob = _keybox_blob(packet)
        v2 = _keybox_blob(packet, version=2)
        legacy = blob[:-20] + b"\x00" * 4 + hashlib.md5(
            blob[:-20], usedforsecurity=False).digest()
        for data in (v2, legacy):
            with self.subTest(blob=data):
                self.assertEqual(badkeys.detectandcheck(header + data, checks=[])["type"], "rsa")

    def test_unsupported_algorithm_is_identified(self):
        body = bytes.fromhex("040000000063")
        result = badkeys.detectandcheck(_packet(6, body), checks=[])
        self.assertEqual(result["type"], "unsupported")
        self.assertIn("fingerprint", result)

    def test_keyring_uses_selected_checks_and_key_recovery(self):
        data = (DATA / "openpgp-keyring.kbx").read_bytes()
        with patch("badkeys.openpgp.checkrsa", return_value={}) as check:
            badkeys.checkopenpgp(data, checks=["fermat"], keyrecover=True)
        self.assertEqual(check.call_count, 2)
        for call in check.call_args_list:
            self.assertEqual(call.kwargs["checks"], ["fermat"])
            self.assertTrue(call.kwargs["keyrecover"])


class TestOpenPgpCli(unittest.TestCase):
    @staticmethod
    def run_cli(*args, data=None, checks="fermat"):
        stdout, stderr = io.StringIO(), io.StringIO()
        with (
            io.TextIOWrapper(io.BytesIO(data or b"")) as stdin,
            patch("sys.argv", ["badkeys", "-c", checks, *args]),
            patch("sys.stdin", stdin),
            patch.object(utils, "_retval", 0),
            patch.object(runcli, "count", 0),
            patch.object(runcli.signal, "signal"),
            redirect_stdout(stdout),
            redirect_stderr(stderr),
        ):
            utils._setret.cache_clear()
            try:
                runcli.runcli()
            except SystemExit as stopped:
                return stopped.code, stdout.getvalue(), stderr.getvalue()
            finally:
                utils._setret.cache_clear()
        msg = "CLI did not exit"
        raise AssertionError(msg)

    def test_binary_files_and_stdin(self):
        for suffix in ("gpg", "kbx"):
            filename = DATA / f"openpgp-keyring.{suffix}"
            for args, data in [([str(filename)], None), (["-"], filename.read_bytes())]:
                with self.subTest(format=suffix, args=args):
                    status, stdout, stderr = self.run_cli("-aj", *args, data=data)
                    self.assertEqual(status, 0, stderr)
                    records = [json.loads(line) for line in stdout.splitlines()]
                    self.assertEqual([key["fingerprint"] for key in records], FINGERPRINTS)

    def test_armored_keyring_and_text_identity(self):
        data = (DATA / "openpgp-keyring.gpg").read_bytes()
        armor = (b"-----BEGIN PGP PUBLIC KEY BLOCK-----\n\n"
                 + base64.b64encode(data) + b"\n-----END PGP PUBLIC KEY BLOCK-----\n")
        status, stdout, stderr = self.run_cli("-a", "-", data=armor)
        self.assertEqual(status, 0, stderr)
        for fingerprint in FINGERPRINTS:
            self.assertIn(fingerprint, stdout)
        self.assertIn("sub:", stdout)

    def test_combined_status_and_quiet_success(self):
        vulnerable = _packet(6, bytes.fromhex("04000000000100040f000203"))
        unsupported = _packet(6, bytes.fromhex("040000000063"))
        for flags in ([], ["-j"]):
            for unscanned in (unsupported, b"\xc6\x05\x04"):
                with self.subTest(flags=flags, unscanned=unscanned):
                    status, _stdout, stderr = self.run_cli(
                        *flags, "-", data=vulnerable + unscanned, checks="smallfactors")
                    self.assertEqual(status, 6, stderr)
        status, stdout, stderr = self.run_cli("-", data=(DATA / "openpgp-keyring.gpg").read_bytes())
        self.assertEqual(status, 0, stderr)
        self.assertEqual(stdout, "")

    def test_empty_corrupt_and_oversized_inputs(self):
        for data in (b"", (DATA / "openpgp-keyring.kbx").read_bytes()[:40],
                     b" " * 2048001):
            for flags in ([], ["-j"]):
                with self.subTest(size=len(data), flags=flags):
                    status, _stdout, stderr = self.run_cli(*flags, "-", data=data)
                    self.assertEqual(status, 2, stderr)

    def test_exact_input_size_limit(self):
        data = (DATA / "openpgp-keyring.gpg").read_bytes()
        data += _packet(61, bytes(2048000 - len(data) - 6))
        status, _stdout, stderr = self.run_cli("-", data=data)
        self.assertEqual(status, 0, stderr)
        status, stdout, stderr = self.run_cli("-j", "-", data=data + b"\x00")
        self.assertEqual(status, 2, stderr)
        self.assertIn("exceeds", json.loads(stdout)["reason"])

    def test_existing_text_formats(self):
        for filename, flags in [("rsa-ok.key", []), ("dsa-sshpub-ietf-example.key", []),
                                ("dsa-sshpub-ietf-example.key", ["--ssh-lines"]),
                                ("rsa-fermat-hexmodulus.txt", ["--moduli"])]:
            with self.subTest(filename=filename, flags=flags):
                status, _stdout, stderr = self.run_cli(*flags, str(DATA / filename))
                self.assertEqual(status, 4 if flags == ["--moduli"] else 0, stderr)


if __name__ == "__main__":
    unittest.main()

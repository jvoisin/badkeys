"""Parse OpenPGP public exports, legacy keyrings, and GnuPG keyboxes.

Packet framing, MPIs, and armor follow RFC 9580
https://www.rfc-editor.org/rfc/rfc9580.html
The v3/v4 key layouts and algorithm IDs follow RFC 4880
https://www.rfc-editor.org/rfc/rfc4880.html
GnuPG exports binary data by default and supports ASCII armor with --armor:
https://www.gnupg.org/documentation/manuals/gnupg/GPG-Input-and-Output.html
"""

import base64
import binascii
import hashlib
from io import BytesIO

from .checks import checkall, checkdsa, checkrsa, defaultchecks
from .keybox import KEYBOX_MAGIC, keyblocks

_ARMOR_BEGIN = b"-----BEGIN PGP PUBLIC KEY BLOCK-----"
_ARMOR_END = "-----END PGP PUBLIC KEY BLOCK-----"
_PRIVATE_ARMOR_BEGIN = b"-----BEGIN PGP PRIVATE KEY BLOCK-----"
_PRIVATE_ARMOR_END = b"-----END PGP PRIVATE KEY BLOCK-----"

# Public-key packet algorithm IDs from RFC 4880
_RSA_ALGORITHMS = {1, 2, 3}
_ELGAMAL_ALGORITHMS = {16, 20}
_ALGO_DSA = 17
_ALGO_ECDH = 18
_ALGO_ECDSA = 19
_EC_ALGORITHMS = {_ALGO_ECDH, _ALGO_ECDSA, 22}

# Key packet tags from RFC 9580
_TAG_SECRET_KEY = 5
_TAG_PUBLIC_KEY = 6
_TAG_SECRET_SUBKEY = 7
_TAG_PUBLIC_SUBKEY = 14

_CURVES = {
    bytes.fromhex("2a8648ce3d030107"): ("p256", 32),
    bytes.fromhex("2b81040022"): ("p384", 48),
    bytes.fromhex("2b81040023"): ("p521", 66),
    bytes.fromhex("2b8104000a"): ("secp256k1", 32),
}
_ED25519_OID = bytes.fromhex("2b06010401da470f01")
_CURVE25519_OID = bytes.fromhex("2b060104019755010501")


def _read(stream, length, what="OpenPGP packet"):
    data = stream.read(length)
    if len(data) != length:
        raise ValueError(f"Truncated {what}")
    return data


def _uint(stream, length):
    return int.from_bytes(_read(stream, length), "big")


def _packet_length(stream):
    first = _uint(stream, 1)
    if first < 192:
        return first, False
    if first < 224:
        return ((first - 192) << 8) + _uint(stream, 1) + 192, False
    if first == 255:
        return _uint(stream, 4), False
    return 1 << (first & 0x1F), True


def _packets(data):
    stream = BytesIO(data)
    while stream.tell() < len(data):
        header = _uint(stream, 1)
        if not header & 0x80:
            raise ValueError("Invalid OpenPGP packet header")

        if header & 0x40:
            tag = header & 0x3F
            length, partial = _packet_length(stream)
            body = bytearray()
            while True:
                body.extend(_read(stream, length))
                if not partial:
                    break
                length, partial = _packet_length(stream)
            body = bytes(body)
        else:
            tag = (header >> 2) & 0x0F
            length_type = header & 3
            if length_type == 3:
                body = stream.read()
            else:
                body = _read(stream, (1, 2, 4)[length_type])
                length = int.from_bytes(body, "big")
                body = _read(stream, length)
        yield tag, body


def _mpi(stream):
    bit_length = _uint(stream, 2)
    raw = _read(stream, (bit_length + 7) // 8, "OpenPGP MPI")
    value = int.from_bytes(raw, "big")
    if value.bit_length() != bit_length:
        raise ValueError("Invalid OpenPGP MPI")
    return value, raw


def _mpis(stream, count):
    return tuple(_mpi(stream)[0] for _ in range(count))


def _check_curve(stream, algorithm, checks):
    oid = _read(stream, _uint(stream, 1), "OpenPGP curve OID")
    _point, point = _mpi(stream)
    if algorithm == _ALGO_ECDH:
        _read(stream, _uint(stream, 1), "OpenPGP ECDH parameters")
    if stream.read(1):
        raise ValueError("Unexpected data in OpenPGP elliptic-curve key")

    curve_info = _CURVES.get(oid)
    if algorithm in {_ALGO_ECDSA, _ALGO_ECDH} and curve_info is not None:
        curve, size = curve_info
        if len(point) != 1 + size * 2 or point[0] != 4:
            raise ValueError("Invalid OpenPGP elliptic-curve point")
        x = int.from_bytes(point[1:1 + size], "big")
        y = int.from_bytes(point[1 + size:], "big")
        result = {"type": "ec", "curve": curve, "x": x, "y": y}
    else:
        if algorithm == _ALGO_ECDSA:
            return {"type": "unsupported", "results": {}}
        if oid == _ED25519_OID:
            curve = "ed25519"
        elif oid == _CURVE25519_OID:
            curve = "curve25519"
        else:
            return {"type": "unsupported", "results": {}}
        if len(point) != 33 or point[0] != 0x40:
            raise ValueError("Invalid OpenPGP 25519 public key")
        x = int.from_bytes(point[1:], "big")
        result = {"type": "ec", "curve": curve, "x": x}
    result["results"] = checkall(x, checks=checks)
    return result


def _check_public_key(body, checks, keyrecover):
    result = {}
    try:
        stream = BytesIO(body)
        version = _uint(stream, 1)
        if version == 4:
            framed = b"\x99" + len(body).to_bytes(2, "big") + body
            result["fingerprint"] = hashlib.sha1(framed, usedforsecurity=False).hexdigest().upper()
        if version not in {3, 4}:
            return {"type": "unsupported", "results": {},
                    "reason": f"Unsupported OpenPGP key version: {version}"}
        _read(stream, 6 if version == 3 else 4)
        algorithm = _uint(stream, 1)
        if version == 3 and algorithm not in _RSA_ALGORITHMS:
            return {"type": "unsupported", "results": {},
                    "reason": "Only RSA is supported for OpenPGP v3 keys"}

        if algorithm in _RSA_ALGORITHMS:
            n, nbytes = _mpi(stream)
            e, ebytes = _mpi(stream)
            if version == 3:
                fingerprint = hashlib.md5(nbytes + ebytes, usedforsecurity=False)
                result["fingerprint"] = fingerprint.hexdigest().upper()
            parsed = {"type": "rsa", "n": n, "e": e, "bits": n.bit_length(),
                      "results": checkrsa(n, e=e, checks=checks, keyrecover=keyrecover)}
        elif algorithm == _ALGO_DSA:
            p, q, g, y = _mpis(stream, 4)
            parsed = {"type": "dsa", "y": y, "p": p, "q": q, "g": g, "bits": p.bit_length(),
                      "results": checkdsa(y, p=p, checks=checks)}
        elif algorithm in _ELGAMAL_ALGORITHMS:
            _p, _g, y = _mpis(stream, 3)
            parsed = {"type": "dh", "y": y, "results": checkall(y, checks=checks)}
        elif algorithm in _EC_ALGORITHMS:
            result.update(_check_curve(stream, algorithm, checks))
            return result
        else:
            result.update({"type": "unsupported", "results": {}})
            return result
        if stream.read(1):
            result.update(_unparseable(ValueError("Unexpected data in OpenPGP key")))
        else:
            result.update(parsed)
    except (ValueError, OverflowError) as ex:
        result.update(_unparseable(ex))
    return result


def _decode_armor(data):
    try:
        lines = data.decode("ascii").splitlines()
        blank = lines.index("", 1)
        end = lines.index(_ARMOR_END, blank + 1)
    except (UnicodeDecodeError, ValueError) as ex:
        raise ValueError("Invalid OpenPGP armor") from ex
    if lines[0].encode() != _ARMOR_BEGIN:
        raise ValueError("Invalid OpenPGP armor header")

    content = lines[blank + 1:end]
    checksums = [line[1:] for line in content if line.startswith("=")]
    if len(checksums) > 1:
        raise ValueError("Invalid OpenPGP armor checksum")
    try:
        payload = "".join(line.strip() for line in content if not line.startswith("="))
        decoded = base64.b64decode(payload, validate=True)
        checksum = base64.b64decode(checksums[0], validate=True) if checksums else None
    except (binascii.Error, ValueError) as ex:
        raise ValueError("Invalid OpenPGP armor data") from ex

    if checksum is not None:
        crc = 0xB704CE
        for byte in decoded:
            crc ^= byte << 16
            for _ in range(8):
                crc = (crc << 1) ^ (0x1864CFB if crc & 0x800000 else 0)
        if len(checksum) != 3 or checksum != (crc & 0xFFFFFF).to_bytes(3, "big"):
            raise ValueError("OpenPGP armor checksum mismatch")
    return decoded


def _unparseable(error):
    return {"type": "unparseable", "results": {}, "reason": str(error), "errmsg": str(error)}


def _public_keys(data, checks, keyrecover):
    primary = None
    found = False
    for tag, body in _packets(data):
        if tag not in {_TAG_PUBLIC_KEY, _TAG_PUBLIC_SUBKEY, _TAG_SECRET_KEY, _TAG_SECRET_SUBKEY}:
            continue
        found = True
        if tag in {_TAG_SECRET_KEY, _TAG_SECRET_SUBKEY}:
            if tag == _TAG_SECRET_KEY:
                primary = None
            yield {"type": "unsupported", "results": {},
                   "reason": "OpenPGP secret keys are not supported"}
            continue
        result = _check_public_key(body, checks, keyrecover)
        result["kind"] = "pub" if tag == _TAG_PUBLIC_KEY else "sub"
        if tag == _TAG_PUBLIC_KEY:
            primary = result.get("fingerprint")
        if primary:
            result["primary_fingerprint"] = primary
        yield result
    if not found:
        yield {"type": "notfound", "results": {}}


def _keybox_keys(data, checks, keyrecover):
    for keyblock in keyblocks(data):
        if isinstance(keyblock, dict):
            yield keyblock
            continue
        try:
            yield from _public_keys(keyblock, checks, keyrecover)
        except (ValueError, OverflowError) as ex:
            yield _unparseable(ex)


def checkopenpgp(data, checks=None, keyrecover=False):
    if isinstance(data, str):
        data = data.encode("ascii", errors="replace")
    if data.startswith(KEYBOX_MAGIC):
        return {"type": "unsupported", "results": {}}
    if data.startswith(_PRIVATE_ARMOR_BEGIN):
        result = "unsupported" if data.rstrip().endswith(_PRIVATE_ARMOR_END) else "unparseable"
        return {"type": result, "results": {}}

    keys = []
    try:
        if data.startswith(_ARMOR_BEGIN):
            data = _decode_armor(data)
        checks = defaultchecks.keys() if checks is None else checks
        if data[8:12] == KEYBOX_MAGIC:
            keys.extend(_keybox_keys(data, checks, keyrecover))
        else:
            keys.extend(_public_keys(data, checks, keyrecover))
    except (ValueError, OverflowError) as ex:
        keys.append(_unparseable(ex))
    if not keys:
        return {"type": "notfound", "results": {}}
    return keys[0] if len(keys) == 1 else {"type": "hybrid", "results": keys}

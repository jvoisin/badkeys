"""Extract OpenPGP keyblocks from GnuPG keyboxes.

The blob layout is documented in GnuPG's kbx/keybox-blob.c.
"""

import hashlib
from io import BytesIO

KEYBOX_MAGIC = b"KBXf"


def _read(stream, length, what="OpenPGP packet"):
    data = stream.read(length)
    if len(data) != length:
        raise ValueError(f"Truncated {what}")
    return data


def _uint(stream, length):
    return int.from_bytes(_read(stream, length), "big")


def _blob(stream, minimum):
    header = _read(stream, 4, "GnuPG keybox blob")
    length = int.from_bytes(header, "big")
    if length < minimum:
        msg = "Invalid GnuPG keybox blob length"
        raise ValueError(msg)
    return header + _read(stream, length - 4, "GnuPG keybox blob")


def _keyblock(blob):
    if len(blob) < 40:
        msg = "Truncated GnuPG keybox OpenPGP blob"
        raise ValueError(msg)
    checksum = blob[-20:]
    valid = hashlib.sha1(blob[:-20], usedforsecurity=False).digest() == checksum
    if not valid and checksum[:4] == b"\x00" * 4:
        valid = hashlib.md5(blob[:-20], usedforsecurity=False).digest() == checksum[4:]
    if not valid:
        msg = "GnuPG keybox checksum mismatch"
        raise ValueError(msg)

    stream = BytesIO(blob[:-20])
    _read(stream, 8)
    offset = _uint(stream, 4)
    size = _uint(stream, 4)
    count = _uint(stream, 2)
    record_size = _uint(stream, 2)
    if not count or record_size < (28 if blob[5] == 1 else 56):
        msg = "Invalid GnuPG keybox key information"
        raise ValueError(msg)
    _read(stream, count * record_size, "GnuPG keybox key information")
    _read(stream, _uint(stream, 2), "GnuPG keybox serial number")
    for what, minimum in (("user ID", 12), ("signature", 4)):
        count = _uint(stream, 2)
        record_size = _uint(stream, 2)
        if count and record_size < minimum:
            msg = f"Invalid GnuPG keybox {what} information"
            raise ValueError(msg)
        _read(stream, count * record_size, f"GnuPG keybox {what} information")
    _read(stream, 16, "GnuPG keybox trust and timestamps")
    _read(stream, _uint(stream, 4), "GnuPG keybox reserved space")
    if offset < stream.tell() or not size or offset + size > len(blob) - 20:
        msg = "Invalid GnuPG keybox keyblock bounds"
        raise ValueError(msg)
    return blob[offset:offset + size]


def keyblocks(data):
    """Yield keyblock bytes or a result for an unscanned blob.

    Raises:
        ValueError: The keybox header or blob framing is malformed.
    """
    stream = BytesIO(data)
    header = _blob(stream, 32)
    if header[4] != 1 or header[8:12] != KEYBOX_MAGIC:
        msg = "Invalid GnuPG keybox header"
        raise ValueError(msg)
    if header[5] != 1:
        yield {"type": "unsupported", "results": {},
               "reason": f"Unsupported GnuPG keybox header version: {header[5]}"}
        return
    while stream.tell() < len(data):
        blob = _blob(stream, 5)
        if blob[4] == 0:
            continue
        if blob[4] != 2 or (len(blob) >= 6 and blob[5] not in {1, 2}):
            yield {"type": "unsupported", "results": {},
                   "reason": "Unsupported GnuPG keybox blob type or version"}
            continue
        try:
            keyblock = _keyblock(blob)
        except (ValueError, OverflowError) as ex:
            yield {"type": "unparseable", "results": {}, "reason": str(ex), "errmsg": str(ex)}
            continue
        if int.from_bytes(blob[6:8], "big") & 1:
            yield {"type": "unsupported", "results": {},
                   "reason": "GnuPG keybox secret keys are not supported"}
        else:
            yield keyblock

"""
checksum_ref.py -- INDEPENDENT reference implementation of the `unmkpkg`
checksum, written as a cross-check against `checksum.py`.

Where `checksum.py` follows the literal P2 steps (little-endian interpret +
byte-swap of each word, byte-swap of the total), this reference uses the
algebraically equivalent but independently coded formulation:

  * each padded 4-byte chunk is read directly as a BIG-endian 32-bit word
    via `struct.unpack`;
  * those words are summed modulo 2**32;
  * the total is emitted directly as a BIG-endian 4-byte integer, which equals
    "byte-swap the total, store little-endian".

It shares no code with `checksum.py`. If the two ever disagree on any input,
the cross-check test fails loudly -- that is the whole point of keeping a
separate reference.
"""

from __future__ import annotations

import struct

_MOD = 1 << 32


def _as_bytes(body: object) -> bytes:
    if not isinstance(body, (bytes, bytearray, memoryview)):
        raise TypeError("body must be bytes-like")
    return bytes(body)


def checksum_bytes(body: object) -> bytes:
    """Return the 4 checksum bytes to append after `body`."""
    data = _as_bytes(body)
    pad = (-len(data)) % 4
    padded = data + b"\x00" * pad
    total = 0
    for (word,) in struct.iter_unpack(">I", padded):
        total = (total + word) % _MOD
    return struct.pack(">I", total)


def checksum_word(body: object) -> int:
    """Return the checksum as the little-endian-interpreted 32-bit word.

    (Mirrors `checksum.py.checksum_word`: the int X stored little-endian.)
    """
    return int.from_bytes(checksum_bytes(body), "little")

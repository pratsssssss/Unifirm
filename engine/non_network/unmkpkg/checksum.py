"""
checksum.py -- Standalone implementation of the AC15 `unmkpkg` package
checksum (authorized firmware-fuzzing benchmark).

This module is DELIBERATELY independent of the package parser/generator: it
operates only on a raw `body` byte string (everything in the package except the
final 4-byte checksum field) and knows nothing about entries, names or sizes.

Algorithm (from the verified P2 reverse-engineering phase)
----------------------------------------------------------
The checksum covers the complete package body, excluding the final checksum
field. For each 4-byte chunk of the body:

  1. Zero-pad the final partial chunk on the right to 4 bytes.
  2. Interpret the chunk as a little-endian 32-bit word.
  3. Byte-swap the word.
  4. Add it to a running 32-bit total, modulo 2**32.

Finally, byte-swap the total and emit it as a 4-byte little-endian integer.

Note that "interpret little-endian then byte-swap" is identical to "interpret
big-endian", and "byte-swap the total then store little-endian" is identical to
"store the total big-endian". This module follows the literal P2 steps so the
correspondence with the reference remains auditable; `checksum_ref.py` provides
an independent implementation written the other way for cross-checking.
"""

from __future__ import annotations

MASK32 = 0xFFFFFFFF


def _require_bytes(body: object) -> bytes:
    """Reject unsupported input types safely; accept bytes/bytearray/memoryview."""
    if isinstance(body, (bytes, bytearray, memoryview)):
        return bytes(body)
    raise TypeError(
        f"checksum body must be bytes-like, got {type(body).__name__}"
    )


def _bswap32(word: int) -> int:
    """Byte-swap a 32-bit word using explicit 32-bit modular arithmetic."""
    word &= MASK32
    return (
        ((word & 0x000000FF) << 24)
        | ((word & 0x0000FF00) << 8)
        | ((word & 0x00FF0000) >> 8)
        | ((word & 0xFF000000) >> 24)
    ) & MASK32


def checksum_word(body: object) -> int:
    """Return the 32-bit checksum word for `body`, exactly per the P2 algorithm.

    This is the integer value `X` such that the package stores `X` as a 4-byte
    little-endian integer appended after the body.
    """
    data = _require_bytes(body)
    total = 0
    for i in range(0, len(data), 4):
        chunk = data[i : i + 4]
        if len(chunk) < 4:  # zero-pad the final partial chunk on the right
            chunk = chunk + b"\x00" * (4 - len(chunk))
        # interpret little-endian, then byte-swap
        word = chunk[0] | (chunk[1] << 8) | (chunk[2] << 16) | (chunk[3] << 24)
        total = (total + _bswap32(word)) & MASK32
    return _bswap32(total)


def checksum_bytes(body: object) -> bytes:
    """Return the 4 checksum bytes to append after `body` (little-endian word)."""
    return checksum_word(body).to_bytes(4, "little")


def verify(package: object) -> bool:
    """True iff `package` (body + trailing 4-byte checksum) has a valid checksum.

    Requires at least 4 bytes (the checksum field itself). The body may be empty.
    """
    pkg = _require_bytes(package)
    if len(pkg) < 4:
        raise ValueError("package must be at least 4 bytes (the checksum field)")
    body, stored = pkg[:-4], pkg[-4:]
    return checksum_bytes(body) == stored


if __name__ == "__main__":
    import sys

    if len(sys.argv) != 2:
        print("usage: python3 -I checksum.py <file>", file=sys.stderr)
        raise SystemExit(2)
    with open(sys.argv[1], "rb") as fh:
        blob = fh.read()
    print(f"len={len(blob)} body_checksum={checksum_bytes(blob).hex()}")
    if len(blob) >= 4:
        print(f"as-package valid={verify(blob)}")

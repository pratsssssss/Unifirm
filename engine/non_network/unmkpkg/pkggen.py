"""
pkggen.py -- Deterministic seed generator and structure-aware parser for the
AC15 `unmkpkg` package format (P3).

Package format (verified in P2)
-------------------------------
    package := entry{1..16} checksum
    entry   := namelen filesize name content
    namelen : unsigned 32-bit big-endian  (length of `name` in bytes)
    filesize: unsigned 32-bit big-endian  (length of `content` in bytes)
    name    : exactly `namelen` bytes, NO terminating NUL
    content : exactly `filesize` bytes
    checksum: 4 bytes, little-endian of the P2 checksum word over the body
              (the body is every byte before the checksum field).

There is no magic/signature field and no entry-count field: the number of
entries is recovered by walking entries until only the 4 checksum bytes remain.

The generator is fully deterministic: identical inputs always produce identical
bytes. It validates ranges and rejects malformed input instead of emitting a
corrupt package.
"""

from __future__ import annotations

import os
import struct
from dataclasses import dataclass
from typing import List, Sequence, Tuple, Union

import checksum  # primary P2 checksum implementation

MAX_ENTRIES = 16
U32_MAX = 0xFFFFFFFF

NameLike = Union[str, bytes, bytearray]
Entry = Tuple[NameLike, Union[str, bytes, bytearray]]


def _to_name_bytes(name: NameLike) -> bytes:
    if isinstance(name, str):
        b = name.encode("utf-8")
    elif isinstance(name, (bytes, bytearray)):
        b = bytes(name)
    else:
        raise TypeError(f"name must be str/bytes, got {type(name).__name__}")
    if b"\x00" in b:
        raise ValueError("name must not contain a NUL byte")
    if len(b) > U32_MAX:
        raise ValueError("namelen exceeds u32 range")
    return b


def _to_content_bytes(content: Union[str, bytes, bytearray]) -> bytes:
    if isinstance(content, str):
        b = content.encode("utf-8")
    elif isinstance(content, (bytes, bytearray)):
        b = bytes(content)
    else:
        raise TypeError(f"content must be str/bytes, got {type(content).__name__}")
    if len(b) > U32_MAX:
        raise ValueError("filesize exceeds u32 range")
    return b


def build_body(entries: Sequence[Entry]) -> bytes:
    """Serialize entries into a package *body* (no checksum). Validates input."""
    if not isinstance(entries, Sequence) or isinstance(entries, (str, bytes)):
        raise TypeError("entries must be a sequence of (name, content) pairs")
    n = len(entries)
    if not (1 <= n <= MAX_ENTRIES):
        raise ValueError(f"entry count must be 1..{MAX_ENTRIES}, got {n}")

    out = bytearray()
    for idx, pair in enumerate(entries):
        try:
            name, content = pair
        except (TypeError, ValueError) as exc:
            raise ValueError(f"entry {idx} is not a (name, content) pair") from exc
        nb = _to_name_bytes(name)
        cb = _to_content_bytes(content)
        out += struct.pack(">I", len(nb))  # namelen  (u32 big-endian)
        out += struct.pack(">I", len(cb))  # filesize (u32 big-endian)
        out += nb                          # name, no NUL terminator
        out += cb                          # content
    return bytes(out)


def build_package(entries: Sequence[Entry]) -> bytes:
    """Serialize entries into a complete package: body + 4-byte checksum."""
    body = build_body(entries)
    return body + checksum.checksum_bytes(body)


# --------------------------------------------------------------------------
# Structure-aware parser (used by the validation script for reporting; the
# fuzzing-time parser is the independent C implementation in the mutator).
# --------------------------------------------------------------------------
@dataclass
class ParsedEntry:
    namelen: int
    filesize: int
    name: bytes
    content: bytes


@dataclass
class Parsed:
    entries: List[ParsedEntry]
    stored_checksum: bytes
    expected_checksum: bytes
    structural_ok: bool
    checksum_ok: bool
    note: str = ""


def parse_package(blob: Union[bytes, bytearray]) -> Parsed:
    """Parse a package for reporting. Distinguishes structural validity from
    checksum validity; never raises on malformed input (reports instead)."""
    if not isinstance(blob, (bytes, bytearray)):
        raise TypeError("blob must be bytes-like")
    blob = bytes(blob)
    if len(blob) < 4:
        return Parsed([], b"", b"", False, False, "shorter than checksum field")

    body, stored = blob[:-4], blob[-4:]
    expected = checksum.checksum_bytes(body)
    checksum_ok = stored == expected

    entries: List[ParsedEntry] = []
    pos = 0
    note = ""
    structural_ok = True
    while pos < len(body):
        if len(entries) >= MAX_ENTRIES:
            structural_ok = False
            note = f"more than {MAX_ENTRIES} entries"
            break
        if len(body) - pos < 8:
            structural_ok = False
            note = "trailing bytes too short for an entry header"
            break
        namelen, filesize = struct.unpack_from(">II", body, pos)
        pos += 8
        if (len(body) - pos) < namelen + filesize:
            structural_ok = False
            note = "entry name/content overruns body"
            break
        name = body[pos : pos + namelen]
        pos += namelen
        content = body[pos : pos + filesize]
        pos += filesize
        entries.append(ParsedEntry(namelen, filesize, name, content))

    if structural_ok and not entries:
        structural_ok = False
        note = "no entries"

    return Parsed(entries, stored, expected, structural_ok, checksum_ok, note)


# --------------------------------------------------------------------------
# Deterministic fixtures
# --------------------------------------------------------------------------
def fixtures() -> "dict[str, bytes]":
    """Return the named, deterministic seed/fixture packages.

    `seed_*` are ordinary valid packages for the normal fuzzing corpus.
    `boundary_*` are deliberately boundary-oriented and kept separate from the
    ordinary mutation path (used only for controlled testing).
    """
    out: "dict[str, bytes]" = {}

    # 1. A minimal ordinary package: a single small entry.
    out["seed_minimal"] = build_package([("a.txt", b"hello\n")])

    # 2. A multiple-entry package.
    out["seed_multi"] = build_package(
        [
            ("etc/passwd.bak", b"root:x:0:0:\n"),
            ("readme", b"two-entry package\n"),
            ("bin/run.sh", b"#!/bin/sh\necho hi\n"),
        ]
    )

    # 3. A package whose BODY length is not divisible by four (exercises the
    #    final partial-chunk path of the checksum). name(1)+content(2) plus the
    #    8-byte header = 11 bytes body => 11 % 4 == 3.
    out["seed_unaligned"] = build_package([("x", b"hi")])

    # 4. A deterministic boundary-oriented fixture: maximum entry count (16),
    #    each with a 1-byte name and empty content. Kept separate from ordinary
    #    seeds; useful for controlled max-entry testing.
    boundary_entries = [(bytes([ord("a") + i]), b"") for i in range(MAX_ENTRIES)]
    out["boundary_max_entries"] = build_package(boundary_entries)

    return out


def main(argv: Sequence[str]) -> int:
    if len(argv) != 2:
        print("usage: python3 -I pkggen.py <output_dir>", file=os.sys.stderr)
        return 2
    out_dir = argv[1]
    os.makedirs(out_dir, exist_ok=True)
    for name, blob in fixtures().items():
        path = os.path.join(out_dir, name + ".pkg")
        with open(path, "wb") as fh:
            fh.write(blob)
        parsed = parse_package(blob)
        print(
            f"{name:22s} {len(blob):5d} bytes  entries={len(parsed.entries):2d}  "
            f"checksum={parsed.stored_checksum.hex()}  ok={parsed.checksum_ok}"
        )
    return 0


if __name__ == "__main__":
    import sys

    raise SystemExit(main(sys.argv))

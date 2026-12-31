#!/usr/bin/env python3
"""Section-header-free reader of an ELF32 file's dynamic symbol table (imports and exports).

    dynsyms.py <elf> [--json]

Stripped embedded binaries (OpenWrt's are sstripped: 0 section headers) still carry everything the dynamic loader
needs in PT_DYNAMIC: DT_SYMTAB, DT_STRTAB, DT_STRSZ and the symbol count (DT_MIPS_SYMTABNO on MIPS, DT_HASH nchain
otherwise, DT_GNU_HASH as a last resort). This module reads only that, in the file's own byte order, so it works for
MIPS32 LE/BE and ARM32 alike. On MIPS it also returns the GOT layout (DT_PLTGOT, DT_MIPS_LOCAL_GOTNO,
DT_MIPS_GOTSYM): global GOT entry i belongs to dynamic symbol DT_MIPS_GOTSYM + i, which is how MIPS code reaches an
imported function (lw t9, off(gp); jalr t9).

No disassembly is done here: call sites in MIPS16 code cannot be decoded by the vendored capstone (see
docs/MIPS_NETWORK_TARGETS.md), so callers of an import are not claimed.
"""
from __future__ import annotations

import json
import struct
import sys
from pathlib import Path
from typing import Any

DT_NULL, DT_NEEDED, DT_PLTGOT, DT_HASH, DT_STRTAB, DT_SYMTAB, DT_STRSZ, DT_SYMENT, DT_SONAME = 0, 1, 3, 4, 5, 6, 10, 11, 14
DT_GNU_HASH = 0x6FFFFEF5
DT_MIPS_LOCAL_GOTNO, DT_MIPS_SYMTABNO, DT_MIPS_GOTSYM = 0x7000000A, 0x70000011, 0x70000013
PT_LOAD, PT_DYNAMIC = 1, 2
STT = {0: "NOTYPE", 1: "OBJECT", 2: "FUNC", 3: "SECTION", 4: "FILE", 5: "COMMON", 6: "TLS"}
STB = {0: "LOCAL", 1: "GLOBAL", 2: "WEAK"}
SHN_UNDEF = 0


class DynsymError(ValueError):
    pass


def _segments(data: bytes, e: str) -> list[tuple[int, int, int, int, int]]:
    if data[:4] != b"\x7fELF" or data[4] != 1:
        raise DynsymError("not an ELF32 file")
    phoff, = struct.unpack_from(e + "I", data, 28)
    phentsize, phnum = struct.unpack_from(e + "HH", data, 42)
    segs = []
    for i in range(phnum):
        o = phoff + i * phentsize
        if o + 32 > len(data):
            raise DynsymError("program header outside the file")
        p_type, p_offset, p_vaddr, _p, p_filesz, p_memsz, _f, _a = struct.unpack_from(e + "8I", data, o)
        segs.append((p_type, p_offset, p_vaddr, p_filesz, p_memsz))
    return segs


def _v2o(segs, vaddr: int, size: int = 1) -> int:
    for t, off, va, fsz, _msz in segs:
        if t == PT_LOAD and va <= vaddr and vaddr + size <= va + fsz:
            return off + (vaddr - va)
    raise DynsymError(f"address 0x{vaddr:x} is not file-backed")


def read_dynsyms(path: str | Path) -> dict[str, Any]:
    data = Path(path).read_bytes()
    if len(data) < 52:
        raise DynsymError("file too small")
    e = "<" if data[5] == 1 else ">"
    machine, = struct.unpack_from(e + "H", data, 18)
    e_type, = struct.unpack_from(e + "H", data, 16)
    segs = _segments(data, e)
    dyn = [s for s in segs if s[0] == PT_DYNAMIC]
    if not dyn:
        return {"machine": machine, "type": e_type, "needed": [], "imports": [], "exports": [], "got": None,
                "load_base": 0, "func_exports": []}
    _t, doff, _va, dsz, _m = dyn[0]
    tags: dict[int, list[int]] = {}
    for o in range(doff, doff + dsz, 8):
        tag, val = struct.unpack_from(e + "iI", data, o)
        if tag == DT_NULL:
            break
        tags.setdefault(tag & 0xFFFFFFFF, []).append(val)
    try:
        strtab = _v2o(segs, tags[DT_STRTAB][0])
        strsz = tags[DT_STRSZ][0]
        symtab = _v2o(segs, tags[DT_SYMTAB][0])
    except KeyError as exc:
        raise DynsymError(f"missing dynamic tag {exc}") from None
    syment = tags.get(DT_SYMENT, [16])[0]
    if DT_MIPS_SYMTABNO in tags:
        nsym = tags[DT_MIPS_SYMTABNO][0]
    elif DT_HASH in tags:
        nsym, = struct.unpack_from(e + "I", data, _v2o(segs, tags[DT_HASH][0]) + 4)
    else:
        nsym = (strtab - symtab) // syment if strtab > symtab else 0
    strs = data[strtab:strtab + strsz]

    def name(off: int) -> str:
        end = strs.find(b"\0", off)
        return strs[off:end if end >= 0 else len(strs)].decode("latin-1")

    syms = []
    for i in range(nsym):
        o = symtab + i * syment
        if o + 16 > len(data):
            raise DynsymError("symbol table outside the file")
        st_name, st_value, st_size, st_info, st_other, st_shndx = struct.unpack_from(e + "IIIBBH", data, o)
        syms.append(dict(index=i, name=name(st_name), value=st_value, size=st_size, type=STT.get(st_info & 15, str(st_info & 15)),
                         bind=STB.get(st_info >> 4, str(st_info >> 4)), other=st_other, shndx=st_shndx))
    needed = [name(v) for v in tags.get(DT_NEEDED, [])]
    imports = [s for s in syms if s["name"] and s["shndx"] == SHN_UNDEF]
    exports = [s for s in syms if s["name"] and s["shndx"] != SHN_UNDEF and s["bind"] in ("GLOBAL", "WEAK")]
    got = None
    if machine == 8 and DT_PLTGOT in tags and DT_MIPS_GOTSYM in tags:
        gotsym = tags[DT_MIPS_GOTSYM][0]
        local = tags.get(DT_MIPS_LOCAL_GOTNO, [0])[0]
        got = {"pltgot": tags[DT_PLTGOT][0], "local_gotno": local, "gotsym": gotsym,
               "global_entries": [{"got_vaddr": tags[DT_PLTGOT][0] + 4 * (local + i), "symbol": s["name"],
                                   "import": s["shndx"] == SHN_UNDEF} for i, s in enumerate(syms[gotsym:])]}
    load_base = min((va for t, _o, va, _f, _m in segs if t == PT_LOAD), default=0)
    funcs = sorted({(x["value"] & ~1, x["name"]) for x in exports if x["type"] == "FUNC" and x["value"]})
    return {"machine": machine, "type": e_type, "needed": needed, "load_base": load_base, "func_exports": funcs,
            "soname": name(tags[DT_SONAME][0]) if DT_SONAME in tags else None,
            "imports": [s["name"] for s in imports], "exports": [s["name"] for s in exports if s["type"] in ("FUNC", "OBJECT")],
            "got": got}


def main(argv: list[str]) -> int:
    if not argv:
        print(__doc__, file=sys.stderr)
        return 2
    try:
        r = read_dynsyms(argv[0])
    except (OSError, DynsymError, struct.error) as exc:
        print(f"dynsyms: {exc}", file=sys.stderr)
        return 1
    if "--json" in argv:
        print(json.dumps(r, indent=1))
    else:
        print("needed:", " ".join(r["needed"]))
        print("imports:", " ".join(sorted(r["imports"])))
        print("exports:", len(r["exports"]))
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))

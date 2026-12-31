#!/usr/bin/env python3
"""Which handlers store each config key (static). Used by run.sh's result stage for the "stored by:" line.

    python3 -I triage/reporting/stored_by.py <rootfs> <modules ...>   > key<TAB>handler,handler,...

Most CWE-121 findings are "an over-long config value overflows a getter". On the real router such a value can
only exist if some handler stores a request value under that key. This scans the server and its modules for
calls to a config setter (SetValue, SetCfmValue, nvram_set, bcm_nvram_set, acosNvramConfig_set,
envram_set_value) whose first argument is a constant string, and names the function that makes the call
(nearest exported symbol before it, e.g. formSetFirewallCfg). It does not prove the stored value comes from
the request; it shows where a person should look.
"""
import os
import re
import struct
import sys
from collections import defaultdict

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(HERE, "..", "..", "engine", "static_analysis", "_pylibs"))
from capstone import Cs, CS_ARCH_ARM, CS_MODE_ARM          # noqa: E402
from elftools.elf.elffile import ELFFile                    # noqa: E402

SETTERS = {"SetValue", "SetCfmValue", "nvram_set", "bcm_nvram_set", "acosNvramConfig_set", "envram_set_value"}
KEY = re.compile(r"[A-Za-z][A-Za-z0-9_.:\-]{1,63}")


def scan(path, out):
    raw = open(path, "rb").read()
    e = ELFFile(open(path, "rb"))
    segs = [s for s in e.iter_segments() if s["p_type"] == "PT_LOAD"]

    def va2off(a):
        for s in segs:
            if s["p_vaddr"] <= a < s["p_vaddr"] + s["p_filesz"]:
                return a - s["p_vaddr"] + s["p_offset"]
        return None

    def cstr(a):
        o = va2off(a)
        if o is None or o >= len(raw):
            return None
        end = raw.find(b"\0", o, o + 80)
        if end < 0:
            return None
        try:
            s = raw[o:end].decode("ascii")
        except UnicodeDecodeError:
            return None
        return s if KEY.fullmatch(s) else None

    plt, rel = e.get_section_by_name(".plt"), e.get_section_by_name(".rel.plt")
    stubs = {}
    if plt and rel:
        syms = e.get_section(rel["sh_link"])
        for i, r in enumerate(rel.iter_relocations()):
            n = syms.get_symbol(r["r_info_sym"]).name
            if n in SETTERS:
                stubs[plt["sh_addr"] + 20 + i * 12] = n
    funcs = []
    ds = e.get_section_by_name(".dynsym")
    if ds:
        funcs = sorted((s["st_value"] & ~1, s.name) for s in ds.iter_symbols()
                       if s.name and s["st_info"]["type"] == "STT_FUNC" and s["st_shndx"] != "SHN_UNDEF")
    local_set = {a: n for a, n in funcs if n in SETTERS}     # a module that defines the setter itself
    stubs.update(local_set)
    if not stubs:
        return
    t = e.get_section_by_name(".text")
    if not t:
        return
    tb, td = t["sh_addr"], t.data()
    md = Cs(CS_ARCH_ARM, CS_MODE_ARM)
    regs = {}                                                # register -> constant value (string address)
    pos = 0
    while pos < len(td):                                     # resilient sweep (literal pools stop capstone)
        n_ins = 0
        for i in md.disasm(td[pos:], tb + pos):
            n_ins += 1
            op = i.op_str
            dst = op.split(",")[0].strip() if "," in op else ""
            if i.mnemonic in ("bl", "blx") and op.startswith("#"):
                tgt = int(op[1:], 16)
                if tgt in stubs and regs.get("r0") is not None:
                    key = cstr(regs["r0"])
                    if key:
                        fn = "?"
                        for a, n in funcs:
                            if a <= i.address:
                                fn = n
                            else:
                                break
                        out[key].add(fn)
                for r in ("r0", "r1", "r2", "r3", "ip", "lr"):
                    regs.pop(r, None)
            elif i.mnemonic == "movw":
                regs[dst] = int(op.split("#")[-1], 16)
            elif i.mnemonic == "movt" and dst in regs:
                regs[dst] = (regs[dst] & 0xffff) | (int(op.split("#")[-1], 16) << 16)
            elif i.mnemonic == "ldr" and "[pc" in op:
                m = re.search(r"#(-?0x[0-9a-f]+|-?\d+)", op)
                lit = i.address + 8 + (int(m.group(1), 0) if m else 0)
                lo = va2off(lit)
                regs[dst] = struct.unpack_from("<I", raw, lo)[0] if lo is not None and lo + 4 <= len(raw) else None
            elif i.mnemonic == "add" and re.fullmatch(r"(\w+), pc, \1", op) and regs.get(dst) is not None:
                regs[dst] = (i.address + 8 + regs[dst]) & 0xffffffff  # PIC: ldr rX,=off; add rX, pc, rX
            elif i.mnemonic == "add" and re.fullmatch(r"\w+, (r\d+|sl|fp|ip), (r\d+|sl|fp|ip)", op):
                x, y = op.split(", ")[1:]                      # GOT base + offset (non-PIE GoAhead, PIC libs)
                regs[dst] = ((regs[x] + regs[y]) & 0xffffffff) if regs.get(x) is not None and regs.get(y) is not None else None
            elif i.mnemonic == "mov" and re.fullmatch(r"\w+, (r\d+|ip|lr|sl|fp)", op):
                regs[dst] = regs.get(op.split(", ")[1])
            elif i.mnemonic == "push" or (i.mnemonic.startswith("pop") and "pc" in op):
                regs = {}                                      # function boundary
            elif dst and i.mnemonic not in ("str", "strb", "strh", "cmp", "cmn", "tst", "teq", "push", "stm", "stmdb"):
                regs.pop(dst, None)
            pos = i.address + i.size - tb
        if n_ins == 0:
            pos += 4
            regs = {}


def main():
    root, mods = sys.argv[1], sys.argv[2:]
    out = defaultdict(set)
    for m in mods:
        p = os.path.join(root, m.lstrip("/"))
        if os.path.isfile(p):
            try:
                scan(p, out)
            except Exception as ex:                          # one bad module must not stop the report
                print(f"# {m}: {ex}", file=sys.stderr)
    for k in sorted(out):
        print(f"{k}\t{','.join(sorted(out[k]))}")


if __name__ == "__main__":
    main()

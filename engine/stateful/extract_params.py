#!/usr/bin/env python3
"""Static recovery of each handler's REQUEST parameter names.

GoAhead handlers read request params with websGetVar(wp,"name",def) @0x2babc. The
name is the string the client must send; it is NOT the NVRAM key the handler
later derives (the STATEFUL NVRAM log already shows those). We disassemble each
handler range (httpd.json) and resolve the websGetVar name arg (r1), tracking
values through: LDR-literal loads, MOVW/MOVT, MOV, and stack spills
(STR rX,[fp,#d] / LDR rX,[fp,#d]) -- the common 'ldr r3,=name; str r3,[fp,#-X];
...; ldr r1,[fp,#-X]; bl websGetVar' shape.

Emit out/req_params.json: { Endpoint: {"handler":..,"webs":[names],"strings":[all rodata strings in handler]} }
"""
import json, struct
from capstone import Cs, CS_ARCH_ARM, CS_MODE_ARM
from capstone.arm import (ARM_OP_REG, ARM_OP_MEM, ARM_OP_IMM, ARM_REG_PC,
                          ARM_REG_R0, ARM_REG_R1, ARM_REG_R2, ARM_REG_R3)

import os
HTTPD = os.environ.get("ROOTFS", "rootfs") + os.environ.get("STATEFUL_TARGET", "/bin/httpd")
_L2 = os.environ.get("L2", os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "static_analysis", "out"))
HJSON = os.path.join(_L2, "httpd.json")
GRAM  = os.path.join(_L2, "grammar.json")
_OUTD = os.environ.get("STATEFUL_OUT", os.path.dirname(os.path.abspath(__file__)))
WEBSGETVAR = 0x2babc

from elftools.elf.elffile import ELFFile
elf = ELFFile(open(HTTPD, "rb"))
# websGetVar address: from httpd's dynamic symbols (GoAhead httpd exports it); 0x2babc = AC15 V15.03.05.18
_ds = elf.get_section_by_name(".dynsym")
for _sym in (_ds.iter_symbols() if _ds else []):
    if _sym.name == "websGetVar" and _sym["st_value"]:
        WEBSGETVAR = _sym["st_value"] & ~1
segs = [(s["p_vaddr"], s["p_filesz"], s.data()) for s in elf.iter_segments() if s["p_type"] == "PT_LOAD"]
# .rodata range (to tell strings from ints)
ro_lo = ro_hi = 0
for sec in elf.iter_sections():
    if sec.name == ".rodata":
        ro_lo = sec["sh_addr"]; ro_hi = ro_lo + sec["sh_size"]
def read(va, n):
    for b, sz, d in segs:
        if b <= va < b + sz: return d[va-b:va-b+n]
    return b""
def read_cstr(va, maxn=96):
    if not va or not (ro_lo <= va < ro_hi): return None
    b = read(va, maxn); i = b.find(b"\x00")
    s = b[:i if i >= 0 else len(b)]
    try: t = s.decode("ascii")
    except: return None
    return t
def name_ok(s):
    if not s or not (1 <= len(s) <= 64): return False
    return all(32 < ord(c) < 127 for c in s)

md = Cs(CS_ARCH_ARM, CS_MODE_ARM); md.detail = True

def resolve(addr, size):
    code = read(addr, size)
    regs = {}; stack = {}
    webs = []; strings = set()
    for insn in md.disasm(code, addr):
        m = insn.mnemonic; ops = insn.operands
        if m == "ldr" and len(ops) == 2 and ops[0].type == ARM_OP_REG and ops[1].type == ARM_OP_MEM:
            mem = ops[1].mem
            if mem.base == ARM_REG_PC and mem.index == 0:
                w = read((insn.address + 8 + mem.disp) & 0xFFFFFFFC, 4)
                v = struct.unpack("<I", w)[0] if len(w) == 4 else None
                regs[ops[0].reg] = v
                s = read_cstr(v)
                if name_ok(s): strings.add(s)
            else:                                   # reload from stack slot
                regs[ops[0].reg] = stack.get((mem.base, mem.disp))
        elif m == "str" and len(ops) == 2 and ops[0].type == ARM_OP_REG and ops[1].type == ARM_OP_MEM:
            mem = ops[1].mem
            stack[(mem.base, mem.disp)] = regs.get(ops[0].reg)
        elif m == "movw" and len(ops) == 2 and ops[1].type == ARM_OP_IMM:
            regs[ops[0].reg] = ops[1].imm & 0xFFFF
        elif m == "movt" and len(ops) == 2 and ops[1].type == ARM_OP_IMM:
            regs[ops[0].reg] = (regs.get(ops[0].reg, 0) or 0) & 0xFFFF | ((ops[1].imm & 0xFFFF) << 16)
            s = read_cstr(regs[ops[0].reg])
            if name_ok(s): strings.add(s)
        elif m == "mov" and len(ops) == 2 and ops[0].type == ARM_OP_REG and ops[1].type == ARM_OP_REG:
            regs[ops[0].reg] = regs.get(ops[1].reg)
        elif m == "add" and len(ops) == 3 and ops[0].type == ARM_OP_REG:
            # rD = base + (reg|imm); base may be PC (anchor) -> position-independent string
            if ops[1].type == ARM_OP_REG and ops[1].reg == ARM_REG_PC:
                base = insn.address + 8
            elif ops[1].type == ARM_OP_REG:
                base = regs.get(ops[1].reg)
            else:
                base = None
            if base is not None:
                if ops[2].type == ARM_OP_IMM:
                    val = (base + ops[2].imm) & 0xFFFFFFFF
                elif ops[2].type == ARM_OP_REG and regs.get(ops[2].reg) is not None:
                    val = (base + regs[ops[2].reg]) & 0xFFFFFFFF
                else:
                    val = None
                regs[ops[0].reg] = val
                s = read_cstr(val)
                if name_ok(s): strings.add(s)
            else:
                regs[ops[0].reg] = None
        elif m in ("bl", "blx") and len(ops) == 1 and ops[0].type == ARM_OP_IMM:
            if ops[0].imm == WEBSGETVAR:
                s = read_cstr(regs.get(ARM_REG_R1))
                if name_ok(s): webs.append(s)
            for rr in (ARM_REG_R0, ARM_REG_R1, ARM_REG_R2, ARM_REG_R3):
                regs.pop(rr, None)
    # dedupe webs
    seen = set(); w = []
    for x in webs:
        if x not in seen: seen.add(x); w.append(x)
    return w, sorted(strings)

def main():
    hj = json.load(open(HJSON)); funcs = hj["functions"]; handlers = hj["handlers"]
    gram = json.load(open(GRAM)); h2e = {v["handler"]: k for k, v in gram.items()}
    out = {}
    for haddr, hname in handlers.items():
        ep = h2e.get(hname); f = funcs.get(haddr)
        if not ep or not f: continue
        webs, strings = resolve(int(haddr, 16), f["size"])
        out[ep] = {"handler": hname, "webs": webs, "strings": strings}
    json.dump(out, open(os.path.join(_OUTD, "out", "req_params.json"), "w"), indent=1)
    nz = sum(1 for v in out.values() if v["webs"])
    print("handlers with resolved websGetVar names:", nz, "/", len(out))
    for ep in ["SetDeviceName","NatSet","SetRebootTimer","WifiBasicSet","SetUpnp","SetVirtualSer","SetMacFilterCfg","SetQosBand"]:
        if ep in out: print("  %-18s webs=%s"%(ep, out[ep]["webs"][:12]))

if __name__ == "__main__":
    main()

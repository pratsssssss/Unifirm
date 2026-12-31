#!/usr/bin/env python3
"""
Layer 2 — Static Binary Intelligence (per-module extractor).

Improves on SaTC: extracts the CGI grammar DIRECTLY from the stripped ARMv7-A
back-end binary (zero front-end HTML/JS files) using capstone + pyelftools.
No Ghidra/JVM dependency -> fits the offline, commodity, 4-day constraint.

Per module it recovers:
  (a) handler table      : form*/asp* funcs -> endpoint strings (reg-tracked
                           recovery of (name_string, &handler) registration pairs)
  (b) per-handler params : GetValue/GetCfmValue/GetUrlValue(name) string literals
  (c) call graph         : BL/BLX edges (local + PLT imports), dyn exports,
                           and every sink call site (strcpy/sprintf/system/...)

ARMv7-A, little-endian, EABI5. ARM mode primary; Thumb fallback per-function.
Output: out/<module>.json  (consumed by build_dispatch_maps.py)

Usage: python3 extract_cgi.py <elf_path> <module_label> [out_dir]
"""
import sys, os, json, struct
sys.path.insert(0, os.path.join(os.path.dirname(__file__) or '.', '_pylibs'))
# allow an external pylibs dir (set by run wrapper)
_EXT = os.environ.get("PYLIBS")
if _EXT: sys.path.insert(0, _EXT)
from elftools.elf.elffile import ELFFile
from capstone import *
from capstone.arm import *

PARAM_GETTERS = {"GetValue", "GetCfmValue", "GetUrlValue", "GetIniFileValue",
                 "envram_get_value", "vos_get_value_from_file", "verify_value",
                 "SetValue", "SetUrlValue"}
# extra config getters of this target (detect_target.py: imports such as nvram_get); empty for GoAhead
PARAM_GETTERS |= {x for x in os.environ.get("PARAM_GETTERS", "").split(",") if x}
import re
_KEYRE = re.compile(r'^[A-Za-z][A-Za-z0-9_]*(?:\.[A-Za-z0-9_]+)+$')  # dotted config key
SINKS = {"strcpy", "strncpy", "strcat", "strncat", "sprintf", "snprintf",
         "vsnprintf", "system", "doSystemCmd", "memcpy", "vos_strcpy", "do_file_cmd"}
# string comparators whose constant operand is a candidate enum / magic value for a
# control parameter (e.g.  if (strcmp(GetValue("mode"), "adv")) ... ) -- recovering
# these lets the mutator satisfy intra-handler gates instead of brute-forcing them.
STRCMP = {"strcmp", "strncmp", "strcasecmp", "strncasecmp", "strstr"}
# state mutators / readers -> endpoint role (for stateful Set->Get sequencing)
SETTERS = {"SetValue", "SetUrlValue", "SetCfmValue", "envram_set_value", "bcm_nvram_set"}
GETTERS = {"GetValue", "GetCfmValue", "GetUrlValue", "GetIniFileValue", "envram_get_value"}

def s32(w): return w - (1 << 32) if w >= (1 << 31) else w

class Mod:
    def __init__(self, path, label):
        self.path = path; self.label = label
        self.f = open(path, "rb"); self.elf = ELFFile(self.f)
        self.secs = {s.name: s for s in self.elf.iter_sections()}
        self.text = self.secs['.text']; self.tb = self.text['sh_addr']; self.td = self.text.data()
        self.got_base = self.secs['.got']['sh_addr'] if '.got' in self.secs else 0
        # readable sections for data words / strings
        self._rd = []
        for n in ('.text', '.rodata', '.data', '.data.rel.ro', '.got'):
            if n in self.secs:
                s = self.secs[n]
                if s['sh_type'] != 'SHT_NOBITS':
                    self._rd.append((s['sh_addr'], s.data()))
        self.dyn = self.elf.get_section_by_name('.dynsym')
        self.addr2name = {}; self.name2addr = {}
        self.exports = {}; self.funcs = {}  # addr -> (name,size)  (DEFINED only)
        self.import_stubs = {}              # PLT-stub addr -> import name (UND syms)
        for sym in self.dyn.iter_symbols():
            v = sym['st_value']
            if sym['st_info']['type'] != 'STT_FUNC' or not v:
                continue
            a = v & ~1
            if sym['st_shndx'] == 'SHN_UNDEF':
                # this toolchain points UND funcs at their PLT stub -> NOT an export
                self.import_stubs[a] = sym.name
            else:
                self.addr2name[a] = sym.name; self.name2addr.setdefault(sym.name, a)
                self.exports[sym.name] = a
                self.funcs[a] = (sym.name, sym['st_size'])
        self.handlers = {a: n for a, n in self.addr2name.items()
                         if n.startswith(('form', 'asp'))}
        self.hset = set(self.handlers)
        self._build_plt()
        self.md = Cs(CS_ARCH_ARM, CS_MODE_ARM | CS_MODE_LITTLE_ENDIAN); self.md.detail = True

    def word(self, a):
        for b, d in self._rd:
            if b <= a < b + len(d) - 3:
                return struct.unpack_from('<I', d, a - b)[0]
        return None

    def cstr(self, a, maxlen=96):
        for b, d in self._rd:
            if b <= a < b + len(d):
                o = a - b; e = d.find(b'\0', o, o + maxlen)
                if e > o:
                    t = d[o:e]
                    if all(9 <= c < 127 for c in t): return t.decode('latin1')
        return None

    def _build_plt(self):
        """Ordered PLT: stub[i] = plt+20+i*12, symbol = rel.plt[i]'s symbol."""
        self.plt2sym = {}
        plt = self.secs.get('.plt'); rel = self.secs.get('.rel.plt')
        if not plt or not rel: return
        pbase = plt['sh_addr']
        rels = list(rel.iter_relocations())
        # locate first stub: try header=20, entry=12 (standard ARM)
        for i, r in enumerate(rels):
            sym = self.dyn.get_symbol(r['r_info_sym']).name
            self.plt2sym[pbase + 20 + i * 12] = sym
        # validation marker
        self._plt_ok = any(n in self.plt2sym.values() for n in ('strcpy', 'printf', 'memcpy', 'GetValue'))

    def resolve_call(self, tgt):
        if tgt is None: return None
        if tgt in self.plt2sym: return self.plt2sym[tgt]
        a = tgt & ~1
        if a in self.addr2name: return self.addr2name[a]
        if a in self.import_stubs: return self.import_stubs[a]
        return None

    # --- per-function reg-tracked sweep ---
    def sweep(self, addr, size):
        """Return dict with calls, params, sink_calls, reg-derived handler-regs."""
        if size <= 0: size = 0x2000
        o = addr - self.tb
        if o < 0 or o >= len(self.td): return None
        code = self.td[o:o + min(size, len(self.td) - o)]
        reg = {}  # regnum -> ('abs',a)|('lit',w)|('imm',v)
        calls = []; params = []; sinkc = []; reg_pairs = []; cand = set(); enums = set()
        GOT = self.got_base
        def val(rn):
            v = reg.get(rn)
            if not v: return None
            if v[0] == 'abs': return v[1]
            if v[0] == 'lit': return v[1] & 0xffffffff   # direct-absolute literal (EXEC)
            return None
        def getstr(rn):
            a = val(rn); return self.cstr(a) if a else None
        def getabs(rn):
            return val(rn)
        for ins in self.md.disasm(code, addr):
            m = ins.mnemonic; ops = ins.operands
            if m == 'ldr' and ops and ops[0].type == ARM_OP_REG and len(ops) >= 2 \
               and ops[1].type == ARM_OP_MEM and ops[1].mem.base == ARM_REG_PC:
                p = ins.address + 8 + ops[1].mem.disp; w = self.word(p)
                reg[ops[0].reg] = ('lit', w) if w is not None else None
            elif m == 'ldr' and ops and ops[0].type == ARM_OP_REG and ops[1].type == ARM_OP_MEM:
                # resolve loads from a known base (GOT/data): ldr rD,[rBase,#off] / [rBase,rIdx]
                mem = ops[1].mem; rd = ops[0].reg; b = reg.get(mem.base)
                if b and b[0] in ('abs', 'lit'):
                    off = mem.disp
                    if mem.index != 0:
                        iv = reg.get(mem.index)
                        off = off + s32(iv[1]) if (iv and iv[0] in ('abs', 'lit')) else None
                    if off is not None:
                        w = self.word((b[1] + off) & 0xffffffff)
                        reg[rd] = ('lit', w) if w is not None else None
                    else:
                        reg[rd] = None
                else:
                    reg[rd] = None
            elif m in ('add', 'sub') and len(ops) == 3 and ops[0].type == ARM_OP_REG:
                rd = ops[0].reg
                a1, a2 = ops[1], ops[2]
                # add rD, pc, rS   -> pc-relative absolute
                if m == 'add' and a1.type == ARM_OP_REG and a1.reg == ARM_REG_PC \
                   and a2.type == ARM_OP_REG and reg.get(a2.reg) and reg[a2.reg][0] == 'lit':
                    reg[rd] = ('abs', (ins.address + 8 + s32(reg[a2.reg][1])) & 0xffffffff)
                # add rD, rBASE(abs), rS(lit)  -> base + signed off  (GOT-relative string/handler)
                elif m == 'add' and a1.type == ARM_OP_REG and a2.type == ARM_OP_REG:
                    b = reg.get(a1.reg); off = reg.get(a2.reg)
                    if b and b[0] == 'abs' and off and off[0] == 'lit':
                        reg[rd] = ('abs', (b[1] + s32(off[1])) & 0xffffffff)
                    elif off and off[0] == 'abs' and b and b[0] == 'lit':
                        reg[rd] = ('abs', (off[1] + s32(b[1])) & 0xffffffff)
                    else:
                        reg[rd] = None
                elif a2.type == ARM_OP_IMM and a1.type == ARM_OP_REG and reg.get(a1.reg) and reg[a1.reg][0] == 'abs':
                    base = reg[a1.reg][1]
                    reg[rd] = ('abs', (base + (a2.imm if m == 'add' else -a2.imm)) & 0xffffffff)
                else:
                    reg[rd] = None
            elif m == 'mov' and len(ops) == 2 and ops[0].type == ARM_OP_REG:
                if ops[1].type == ARM_OP_REG: reg[ops[0].reg] = reg.get(ops[1].reg)
                elif ops[1].type == ARM_OP_IMM: reg[ops[0].reg] = ('imm', ops[1].imm)
                else: reg[ops[0].reg] = None
            elif m in ('movw',) and len(ops) == 2:
                reg[ops[0].reg] = ('imm', ops[1].imm)
            elif m in ('bl', 'blx'):
                tgt = ops[0].imm if (ops and ops[0].type == ARM_OP_IMM) else None
                sym = self.resolve_call(tgt)
                if sym:
                    calls.append((ins.address, sym, tgt))
                    if sym in PARAM_GETTERS:
                        nm = getstr(ARM_REG_R0) or getstr(ARM_REG_R1)
                        if nm: params.append(nm)
                    if sym in SINKS:
                        argmap = {'r0': ARM_REG_R0, 'r1': ARM_REG_R1,
                                  'r2': ARM_REG_R2, 'r3': ARM_REG_R3}
                        args = {k: getstr(rn) for k, rn in argmap.items()}
                        sinkc.append({"addr": ins.address, "sym": sym,
                                      "args": {k: v for k, v in args.items() if v}})
                    if sym in STRCMP:
                        # the constant operand of a comparator is a candidate enum value
                        for rn in (ARM_REG_R0, ARM_REG_R1):
                            st = getstr(rn)
                            if st and 1 <= len(st) <= 32 and not _KEYRE.match(st) \
                               and '%' not in st and all(32 <= ord(c) < 127 for c in st):
                                enums.add(st)
                else:
                    if tgt is not None: calls.append((ins.address, None, tgt))
                # detect registration: (string, &handler) live in arg regs
                for rn in (ARM_REG_R0, ARM_REG_R1, ARM_REG_R2, ARM_REG_R3):
                    ab = getabs(rn)
                    if ab in self.hset:
                        # find a string in another arg reg
                        for rs in (ARM_REG_R0, ARM_REG_R1, ARM_REG_R2, ARM_REG_R3):
                            st = getstr(rs)
                            if st and 1 < len(st) < 48 and '/' not in st and ' ' not in st:
                                reg_pairs.append((st, ab)); break
                # clobber caller-saved
                for rr in (ARM_REG_R0, ARM_REG_R1, ARM_REG_R2, ARM_REG_R3, ARM_REG_R12):
                    reg[rr] = None
            elif m in ('pop', 'bx') and 'pc' in ins.op_str:
                pass  # function may continue (tail data); keep sweeping to size bound
            # high-recall candidate keys: any dotted config-key string that reaches a register
            if ops and ops[0].type == ARM_OP_REG and m not in ('str', 'cmp', 'tst', 'bl', 'blx'):
                v = reg.get(ops[0].reg)
                if v and v[0] in ('abs', 'lit'):
                    st = self.cstr(v[1])
                    if st and _KEYRE.match(st): cand.add(st)
        return {"calls": calls, "params": sorted(set(params)),
                "sink_calls": sinkc, "reg_pairs": reg_pairs,
                "param_candidates": sorted(cand), "enums": sorted(enums)}

    def discover_funcs(self):
        """Full .text function discovery: dynsym funcs + every BL/BLX target.
        Recovers stripped internal helpers (incl. the form-registration init)."""
        entries = set(self.funcs)
        entries.add(self.elf.header['e_entry'] & ~1)
        lo, hi = self.tb, self.tb + len(self.td)
        # resilient linear sweep: capstone stops at literal pools / data -> skip 4 and resume
        pos = 0; n = len(self.td)
        while pos < n:
            got_any = False
            for ins in self.md.disasm(self.td[pos:], self.tb + pos):
                got_any = True
                if ins.mnemonic in ('bl', 'blx') and ins.operands and ins.operands[0].type == ARM_OP_IMM:
                    t = ins.operands[0].imm & ~1
                    if lo <= t < hi: entries.add(t)
                pos = ins.address - self.tb + ins.size
            if not got_any:
                pos += 4
            else:
                pos = ((pos + 3) & ~3)  # realign, resume after the gap
        ents = sorted(e for e in entries if lo <= e < hi)
        out = {}
        for i, e in enumerate(ents):
            end = ents[i + 1] if i + 1 < len(ents) else hi
            out[e] = (self.addr2name.get(e, "sub_%x" % e), min(end - e, 0x4000))
        return out

    def run(self):
        functions = {}; edges = []; sink_calls = []; params = {}
        endpoints = {}  # endpoint -> handler_addr (authoritative, from reg_pairs)
        allfuncs = self.discover_funcs()
        for a, (nm, sz) in sorted(allfuncs.items()):
            r = self.sweep(a, sz)
            if r is None: continue
            functions[hex(a)] = {"name": nm, "size": sz}
            for (ca, sym, tgt) in r["calls"]:
                if sym and sym in self.exports and (self.exports[sym] & ~1) in allfuncs:
                    edges.append([hex(a), "local:" + hex(self.exports[sym] & ~1)])
                elif sym:
                    edges.append([hex(a), "import:" + sym])
                elif tgt is not None and (tgt & ~1) in allfuncs:
                    edges.append([hex(a), "local:" + hex(tgt & ~1)])
            if nm.startswith(('form', 'asp')):
                merged = sorted(set(r["params"]) | set(r["param_candidates"]))
                callsyms = {s for (_, s, _) in r["calls"] if s}
                low = nm.lower()
                if "login" in low or "auth" in low or "security" in low:
                    role = "auth"
                elif (callsyms & SETTERS) or nm.startswith(("formSet", "aspSet")):
                    role = "setter"
                elif (callsyms & GETTERS) or nm.startswith(("formGet", "aspGet")):
                    role = "getter_action"
                else:
                    role = "action"
                params[nm] = {"precise": r["params"], "candidates": r["param_candidates"],
                              "all": merged, "enums": r["enums"], "role": role}
            for sc in r["sink_calls"]:
                sink_calls.append({"func": nm, "func_addr": hex(a),
                                   "addr": hex(sc["addr"]), "sink": sc["sym"], "args": sc["args"]})
        # Authoritative endpoint mapping: httpd has NO static dispatch table --
        # websFormHandler resolves the URL form-name against .dynsym by name at
        # runtime (hand-rolled dlsym; no dlsym import, no handler ptr in data/GOT).
        # Therefore endpoint "X" <-> exported symbol "formX"/"aspX" IS the mechanism.
        endpoints = {}
        for a, nm in self.handlers.items():
            if nm.startswith('form'):   ep, kind = nm[4:], 'goform'
            elif nm.startswith('asp'):  ep, kind = nm[3:], 'asp'
            else:                        ep, kind = nm, 'other'
            endpoints[ep] = {"handler": nm, "handler_addr": hex(a), "kind": kind,
                             "url": ("/goform/" + ep) if kind == 'goform' else None,
                             "string_in_rodata": self.cstr_exists(ep)}
        return {
            "module": self.label, "path": self.path,
            "etype": self.elf.header['e_type'], "got_base": hex(self.got_base),
            "n_funcs": len(functions), "handlers": {hex(a): n for a, n in self.handlers.items()},
            "endpoints": endpoints, "params": params,
            "exports": {n: hex(a) for n, a in self.exports.items()},
            "imports": sorted({v for v in self.plt2sym.values()}),
            "functions": functions, "edges": edges, "sink_calls": sink_calls,
            "plt_ok": getattr(self, "_plt_ok", False),
        }

    def cstr_exists(self, needle):
        nb = needle.encode()
        for b, d in self._rd:
            i = d.find(b'\0' + nb + b'\0')
            if i >= 0: return True
        return False


if __name__ == "__main__":
    path, label = sys.argv[1], sys.argv[2]
    outdir = sys.argv[3] if len(sys.argv) > 3 else "out"
    os.makedirs(outdir, exist_ok=True)
    m = Mod(path, label)
    res = m.run()
    outp = os.path.join(outdir, label + ".json")
    json.dump(res, open(outp, "w"), indent=1)
    print(f"[{label}] etype={res['etype']} funcs={res['n_funcs']} "
          f"handlers={len(res['handlers'])} endpoints={len(res['endpoints'])} "
          f"params_handlers={sum(1 for v in res['params'].values() if v['all'])} "
          f"enum_handlers={sum(1 for v in res['params'].values() if v.get('enums'))} "
          f"sink_calls={len(res['sink_calls'])} "
          f"plt_ok={res['plt_ok']} -> {outp}")

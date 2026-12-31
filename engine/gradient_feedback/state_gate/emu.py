#!/usr/bin/env python3
"""
Lightweight linear ARM register/stack emulator for httpd handlers, used to resolve the
RUNTIME NVRAM key passed to each GetValue-family call and to the key-translation wrappers.

Value tags carried in registers / stack slots:
  ('const', n)            integer immediate
  ('str',  va, s)         pointer to a rodata C-string s at VA va
  ('got',)                the GOT-base anchor (0xff3b8) materialised via add rD,pc,rS
  ('fp',)                 frame pointer
  ('sp',)                 stack pointer
  ('slotaddr', off)       address fp+off  (off signed, negative = locals)
  ('load', ...)           an opaque loaded value (used to keep identity of index vars)

GOT-relative string pattern (this binary, ET_EXEC built PIC-style):
     ldr  rX, [pc, #imm]      ; rX = word W
     add  rX, r4, rX          ; rX = GOTBASE + W  -> string VA
r4 is pinned to the GOT base (0xff3b8) in every handler prologue.
"""
import sys
from capstone import Cs, CS_ARCH_ARM, CS_MODE_ARM
from capstone.arm import ARM_OP_REG, ARM_OP_IMM, ARM_OP_MEM

GOTBASE = 0xff3b8

class Emu:
    def __init__(self, b):
        self.b = b
        self.reg = {}     # name -> tag
        self.slot = {}     # fp-relative offset (int) -> tag
        self.spslot = {}   # sp-relative offset -> tag (for stacked args)

    def _rn(self, r):
        return self.b.md.reg_name(r)

    def resolve_str(self, tag):
        if tag and tag[0] == 'str':
            return tag[2]
        return None

    def run(self, va, size, on_call):
        """Linearly emulate [va, va+size). Calls on_call(insn, snapshot) at each bl/blx.
        snapshot = dict r0..r3, sp0 (value at [sp]) with resolved tags."""
        self.reg = {}
        self.slot = {}
        self.spslot = {}
        for x in self.b.disasm_func(va, size):
            self.step(x, on_call)

    def step(self, x, on_call):
        m = x.mnemonic
        ops = x.operands
        b = self.b
        # --- calls ---
        if m in ('bl', 'blx'):
            snap = {
                'addr': x.address,
                'r0': self.reg.get('r0'),
                'r1': self.reg.get('r1'),
                'r2': self.reg.get('r2'),
                'r3': self.reg.get('r3'),
                'sp0': self.spslot.get(0),
                'target': (ops[0].imm if ops and ops[0].type == ARM_OP_IMM else None),
            }
            if on_call:
                on_call(x, snap)
            # calls clobber r0-r3, r12; result unknown
            for r in ('r0','r1','r2','r3','r12','ip'):
                self.reg[r] = ('load', 'retval', x.address)
            return
        if m == 'push' or m == 'pop' or m.startswith('cmp') or m.startswith('b') or m.startswith('strh') or m.startswith('strb'):
            # branches/compares don't change our tracked data values meaningfully here
            return
        if not ops:
            return
        d = ops[0]
        dn = self._rn(d.reg) if d.type == ARM_OP_REG else None
        # --- mov / movw / movt ---
        if m == 'mov' and len(ops) >= 2:
            s = ops[1]
            if s.type == ARM_OP_IMM:
                self.reg[dn] = ('const', s.imm)
            elif s.type == ARM_OP_REG:
                self.reg[dn] = self.reg.get(self._rn(s.reg))
            return
        if m == 'movw' and len(ops) >= 2 and ops[1].type == ARM_OP_IMM:
            self.reg[dn] = ('const', ops[1].imm & 0xffff)
            return
        if m == 'movt' and len(ops) >= 2 and ops[1].type == ARM_OP_IMM:
            cur = self.reg.get(dn)
            lo = cur[1] & 0xffff if (cur and cur[0] == 'const') else 0
            self.reg[dn] = ('const', (ops[1].imm << 16) | lo)
            return
        # --- add ---
        if m == 'add' and len(ops) >= 3:
            a = ops[1]; c = ops[2]
            an = self._rn(a.reg) if a.type == ARM_OP_REG else None
            # add rD, pc, rS  -> GOT base anchor
            if an == 'pc' and c.type == ARM_OP_REG:
                src = self.reg.get(self._rn(c.reg))
                if src and src[0] == 'const':
                    self.reg[dn] = ('got',)   # (x.address+8 + W) == GOTBASE in practice
                    return
                self.reg[dn] = ('got',)
                return
            # add rD, r4(got), rS(const)  -> string VA
            av = self.reg.get(an) if an else None
            if av and av[0] == 'got' and c.type == ARM_OP_REG:
                src = self.reg.get(self._rn(c.reg))
                if src and src[0] == 'const':
                    sva = (GOTBASE + src[1]) & 0xffffffff
                    s = b.cstr(sva) if b.in_rodata(sva) else None
                    self.reg[dn] = ('str', sva, s) if s is not None else ('const', sva)
                    return
            # add rD, fp, #imm  -> slot address
            if an == 'fp' or (av and av[0] == 'fp'):
                if c.type == ARM_OP_IMM:
                    self.reg[dn] = ('slotaddr', c.imm)
                    return
            # add rD, r4(got), #imm
            if av and av[0] == 'got' and c.type == ARM_OP_IMM:
                sva = (GOTBASE + c.imm) & 0xffffffff
                s = b.cstr(sva) if b.in_rodata(sva) else None
                self.reg[dn] = ('str', sva, s) if s is not None else ('const', sva)
                return
            self.reg[dn] = ('load', 'add', x.address)
            return
        if m == 'sub' and len(ops) >= 3:
            a = ops[1]; c = ops[2]
            an = self._rn(a.reg) if a.type == ARM_OP_REG else None
            if an == 'fp' and c.type == ARM_OP_IMM:
                self.reg[dn] = ('slotaddr', -c.imm)
                return
            self.reg[dn] = ('load', 'sub', x.address)
            return
        # --- ldr ---
        if m == 'ldr' and len(ops) >= 2:
            src = ops[1]
            if src.type == ARM_OP_MEM:
                base = self._rn(src.mem.base)
                disp = src.mem.disp
                if base == 'pc':
                    tgt = (x.address + 8) + disp
                    w = b.word(tgt)
                    self.reg[dn] = ('const', w) if w is not None else ('load','pc',x.address)
                    return
                if base == 'fp':
                    self.reg[dn] = self.slot.get(disp, ('load', 'fpslot', disp))
                    return
                if base == 'sp':
                    self.reg[dn] = self.spslot.get(disp, ('load','spslot',disp))
                    return
                self.reg[dn] = ('load', 'mem', x.address)
                return
            return
        # --- str ---
        if m == 'str' and len(ops) >= 2:
            srcn = self._rn(d.reg)   # for str, first op is the value source
            dst = ops[1]
            val = self.reg.get(srcn)
            if dst.type == ARM_OP_MEM:
                base = self._rn(dst.mem.base)
                disp = dst.mem.disp
                if base == 'fp':
                    self.slot[disp] = val
                elif base == 'sp':
                    self.spslot[disp] = val
            return
        # default: destination becomes unknown
        if dn:
            self.reg[dn] = ('load', m, x.address)

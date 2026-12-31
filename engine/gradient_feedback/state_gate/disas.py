#!/usr/bin/env python3
"""
Static ARM analysis helper for AC15 /bin/httpd (ARMv7, uClibc, stripped).

Builds:
  - ELF section/segment map so VA<->file-offset works
  - .rel.plt / PLT stub resolution: VA of each PLT stub -> imported symbol name
  - literal-pool resolver: ldr rX,[pc,#imm] -> loaded 32-bit word (and, if it points
    into .rodata, the C string there)

Reused by resolve_gates.py.  Binary path is passed as an argument (never imported-from).
"""
import sys, struct
from elftools.elf.elffile import ELFFile
from capstone import Cs, CS_ARCH_ARM, CS_MODE_ARM, CS_MODE_THUMB
from capstone.arm import ARM_OP_REG, ARM_OP_IMM, ARM_OP_MEM

class Bin:
    def __init__(self, path):
        self.path = path
        self.f = open(path, 'rb')
        self.elf = ELFFile(self.f)
        self.f.seek(0); self.data = self.f.read()
        self.segs = []  # (vaddr, filesz, off)
        for seg in self.elf.iter_segments():
            if seg['p_type'] == 'PT_LOAD':
                self.segs.append((seg['p_vaddr'], seg['p_filesz'], seg['p_offset'], seg['p_memsz']))
        self.secs = {}
        for s in self.elf.iter_sections():
            self.secs[s.name] = (s['sh_addr'], s['sh_size'], s['sh_offset'])
        self.md = Cs(CS_ARCH_ARM, CS_MODE_ARM)
        self.md.detail = True
        self.plt = {}        # plt_stub_va -> symbol name
        self.got_sym = {}    # got_va -> symbol name
        self._build_plt()

    def va2off(self, va):
        for vaddr, filesz, off, memsz in self.segs:
            if vaddr <= va < vaddr + filesz:
                return off + (va - vaddr)
        return None

    def read(self, va, n):
        o = self.va2off(va)
        if o is None: return None
        return self.data[o:o+n]

    def word(self, va):
        b = self.read(va, 4)
        if b is None or len(b) < 4: return None
        return struct.unpack('<I', b)[0]

    def cstr(self, va, maxlen=128):
        o = self.va2off(va)
        if o is None: return None
        end = self.data.find(b'\x00', o, o+maxlen)
        if end < 0: return None
        try:
            return self.data[o:end].decode('latin-1')
        except Exception:
            return None

    def in_rodata(self, va):
        a, sz, off = self.secs.get('.rodata', (0,0,0))
        return a <= va < a+sz

    def _build_plt(self):
        # map GOT entry VA -> symbol via .rel.plt
        rel = self.elf.get_section_by_name('.rel.plt')
        dynsym = self.elf.get_section_by_name('.dynsym')
        if rel is None or dynsym is None:
            return
        rels = []
        for r in rel.iter_relocations():
            symidx = r['r_info_sym']
            name = dynsym.get_symbol(symidx).name
            self.got_sym[r['r_offset']] = name
            rels.append((r['r_offset'], name))
        # ARM .plt: 20-byte PLT0 header, then one 12-byte stub per .rel.plt entry,
        # in the SAME order as the relocations. Decode each stub's GOT target and,
        # as a cross-check, map it by index to rels[i].
        pa, psz, poff = self.secs['.plt']
        stub = pa + 20
        for i, (got_off, name) in enumerate(rels):
            stub_va = stub + i * 12
            if stub_va + 12 > pa + psz:
                break
            got = self._plt_target(stub_va)
            # prefer decoded target; fall back to index mapping
            sym = self.got_sym.get(got, name)
            self.plt[stub_va] = sym

    def _plt_target(self, stub_va):
        # emulate: add ip,pc,#a ; add ip,ip,#b ; ldr pc,[ip,#c]
        ip = None
        code = self.read(stub_va, 12)
        if code is None: return None
        addr = stub_va
        for insn in self.md.disasm(code, stub_va):
            m = insn.mnemonic
            if m == 'add' and insn.operands and self.md.reg_name(insn.operands[0].reg) == 'ip':
                src = insn.operands[1]
                imm = insn.operands[2].imm if len(insn.operands) > 2 else 0
                if self.md.reg_name(src.reg) == 'pc':
                    ip = (insn.address + 8) + imm
                elif ip is not None:
                    ip = ip + imm
            elif m == 'ldr' and ip is not None:
                op = insn.operands[-1]
                if op.type == ARM_OP_MEM:
                    ip = ip + op.mem.disp
                    return ip
        return ip

    def func_bytes(self, va, size):
        o = self.va2off(va)
        return self.data[o:o+size]

    def disasm_func(self, va, size):
        return list(self.md.disasm(self.func_bytes(va, size), va))


if __name__ == '__main__':
    b = Bin(sys.argv[1])
    print('PLT stubs:', len(b.plt))
    # sanity: print GetValue/SetValue PLT stub addresses
    for stub, name in sorted(b.plt.items()):
        if name in ('GetValue','SetValue','GetCfmValue','GetUrlValue','GetIniFileValue','UnSetValue','SetUrlValue'):
            print(f'  {name:16s} plt={hex(stub)}')

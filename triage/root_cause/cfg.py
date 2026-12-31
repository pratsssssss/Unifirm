"""Static handler-to-sink subgraph (the lightweight Igor-style signal of the plan, item 3).

The plan suggests Ghidra for the handler-to-sink subgraph; Ghidra is not in the toolchain, so this uses capstone
(already used by layer2) for the same job on the stripped ARM httpd:
  * cfg(fn): intra-procedural control-flow graph by recursive descent from a function entry (conditional and
    unconditional branches, returns, gcc jump tables `addls pc, pc, rX, lsl #2` and `ldrls pc, [pc, rX, lsl #2]`);
  * slice(fn, target): the basic blocks of fn from which the call/fault site `target` can be reached.
The triage script keeps, for each function on the shadow call stack from the handler down to the sink, only the
executed blocks that lie in that slice, and hashes them: two crashes with the same sink and (almost) the same
sliced path are one root cause; different sink call sites are never merged."""
import bisect
import collections
import functools

import capstone
from capstone import arm as A
from elftools.elf.elffile import ELFFile


class Binary:
    def __init__(self, path, stops=()):
        self.segs = []
        with open(path, "rb") as f:
            e = ELFFile(f)
            for s in e.iter_segments():
                if s["p_type"] == "PT_LOAD" and s["p_flags"] & 1:
                    self.segs.append((s["p_vaddr"], s.data()))
        self.md = capstone.Cs(capstone.CS_ARCH_ARM, capstone.CS_MODE_ARM)
        self.md.detail = True
        self.stops = set(stops)          # known function entries: a branch there is a tail call

    def insn(self, va):
        for base, data in self.segs:
            if base <= va < base + len(data) - 3:
                return next(self.md.disasm(data[va - base:va - base + 4], va, 1), None)
        return None

    def word(self, va):
        for base, data in self.segs:
            if base <= va < base + len(data) - 3:
                return int.from_bytes(data[va - base:va - base + 4], "little")
        return None


def _writes_pc(i):
    if i.id in (A.ARM_INS_B, A.ARM_INS_BX):
        return True
    if i.id in (A.ARM_INS_POP, A.ARM_INS_LDM, A.ARM_INS_LDMIB, A.ARM_INS_LDMDA, A.ARM_INS_LDMDB):
        return any(o.type == A.ARM_OP_REG and o.reg == A.ARM_REG_PC for o in i.operands)
    ops = i.operands
    return bool(ops) and ops[0].type == A.ARM_OP_REG and ops[0].reg == A.ARM_REG_PC and i.id not in (
        A.ARM_INS_CMP, A.ARM_INS_CMN, A.ARM_INS_TST, A.ARM_INS_TEQ, A.ARM_INS_STR, A.ARM_INS_STM)


class CFG:
    def __init__(self, binary, fn, max_insns=30000):
        self.fn = fn
        succ = collections.defaultdict(set)
        insns, leaders, work = {}, {fn}, [fn]
        while work and len(insns) < max_insns:
            a = work.pop()
            prev = None
            while a not in insns:
                i = binary.insn(a)
                if i is None:
                    break
                insns[a] = i
                cond = i.cc != A.ARM_CC_AL and i.cc != A.ARM_CC_INVALID
                nxt = a + 4
                if not _writes_pc(i) or i.id == A.ARM_INS_BL or i.id == A.ARM_INS_BLX:
                    prev, a = i, nxt
                    continue
                targets = []
                if i.id == A.ARM_INS_B and i.operands[0].type == A.ARM_OP_IMM:
                    t = i.operands[0].imm
                    if t not in binary.stops or t == fn:
                        targets.append(t)
                elif i.id == A.ARM_INS_ADD and len(i.operands) == 3 and i.operands[1].reg == A.ARM_REG_PC:
                    n = _table_size(prev)                     # addls pc, pc, rX, lsl #2
                    targets += [a + 8 + 4 * k for k in range(n + 1)] if n is not None else []
                elif i.id == A.ARM_INS_LDR and i.operands[1].type == A.ARM_OP_MEM and \
                        i.operands[1].mem.base == A.ARM_REG_PC and i.operands[1].mem.index != 0:
                    n = _table_size(prev)                     # ldrls pc, [pc, rX, lsl #2]
                    for k in range((n or -1) + 1):
                        w = binary.word(a + 8 + 4 * k)
                        if w:
                            targets.append(w)
                for t in targets:
                    succ[a].add(t)
                    leaders.add(t)
                    if t not in insns:
                        work.append(t)
                if cond:
                    succ[a].add(nxt)
                    leaders.add(nxt)
                    a = nxt                                   # keep decoding the fall-through
                    continue
                break
        self.insns = insns
        addrs = sorted(insns)
        lead = sorted(set(leaders) & set(addrs))
        self.starts = lead
        self.block_of = {}
        blocks = collections.OrderedDict()
        for a in addrs:
            k = bisect.bisect_right(lead, a) - 1
            b = lead[k] if k >= 0 else a
            if a != b and (a - 4) not in insns:                  # gap: start a new block
                b = a
                lead.insert(bisect.bisect_left(lead, a), a)
            blocks.setdefault(b, []).append(a)
            self.block_of[a] = b
        self.blocks = blocks
        self.edges = collections.defaultdict(set)
        for b, ins in blocks.items():
            last = ins[-1]
            i = insns[last]
            for t in succ.get(last, ()):
                if t in self.block_of:
                    self.edges[b].add(self.block_of[t])
            uncond_transfer = _writes_pc(i) and i.id not in (A.ARM_INS_BL, A.ARM_INS_BLX) and \
                (i.cc == A.ARM_CC_AL or i.cc == A.ARM_CC_INVALID)
            if not uncond_transfer and last + 4 in self.block_of:
                self.edges[b].add(self.block_of[last + 4])

    def block(self, a):
        """basic block containing address a (None if a is not in this function)"""
        if a in self.block_of:
            return self.block_of[a]
        return None

    def reaching(self, target):
        """blocks from which the block containing `target` is reachable (including itself)"""
        t = self.block(target)
        if t is None:
            return set()
        pred = collections.defaultdict(set)
        for b, ss in self.edges.items():
            for s in ss:
                pred[s].add(b)
        seen, work = {t}, [t]
        while work:
            x = work.pop()
            for p in pred[x]:
                if p not in seen:
                    seen.add(p)
                    work.append(p)
        return seen


def _table_size(prev):
    """N from the `cmp rX, #N` that guards a gcc jump table"""
    if prev is not None and prev.id == A.ARM_INS_CMP and len(prev.operands) == 2 and \
            prev.operands[1].type == A.ARM_OP_IMM:
        return prev.operands[1].imm
    return None


class Slicer:
    def __init__(self, path, stops):
        self.bin = Binary(path, stops)

    @functools.lru_cache(maxsize=None)
    def cfg(self, fn):
        return CFG(self.bin, fn)

    @functools.lru_cache(maxsize=None)
    def reach(self, fn, target):
        return frozenset(self.cfg(fn).reaching(target))

    def sliced_path(self, chain, executed):
        """chain: [(function entry, site in it that leads toward the sink)], executed: block starts (TB addresses).
        -> sorted tuple of (function, basic block) that were executed and can reach the sink site."""
        out = set()
        for fn, site in chain:
            g, r = self.cfg(fn), self.reach(fn, site)
            if not r:
                continue
            for x in executed:
                b = g.block(x)
                if b is not None and b in r:
                    out.add((fn, b))
        return tuple(sorted(out))

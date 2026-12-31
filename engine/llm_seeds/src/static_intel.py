#!/usr/bin/env python3
"""
static_intel.py - per-handler static context for LLM prompting.

For a /goform/<Endpoint> handler it recovers, from the real stripped httpd ELF:
  * a disassembly excerpt of the handler entry (capstone ARM),
  * static compare constants: immediates in cmp/subs/mov and referenced
    integer literals (stand-ins for CmpLog operands, which AFL++ does not
    persist to disk -- noted in the track brief),
  * ASCII strings referenced near the handler (LDR =addr -> .rodata),
  * the handler's parameter keys / NVRAM GetValue keys (from layer2 grammar),
  * reachable-sink summary (from layer2 sinks.json).

Pure static; no execution.
"""
import os, sys, json, struct

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(os.path.dirname(os.path.dirname(HERE)), "static_analysis", "_pylibs"))
# robust: also try the fixed main-checkout path
for p in (os.path.join(os.path.dirname(os.path.dirname(HERE)), "static_analysis", "_pylibs"),):
    if os.path.isdir(p):
        sys.path.insert(0, p)

# perplexity-suggestion gap #3: STATEFUL's req_params.json resolves the REAL client-facing
# websGetVar HTTP param name per endpoint (execution-validated), which is more accurate
# than layer2 grammar's own static "params" field. Prefer it when present for this
# endpoint; fall back to grammar's params otherwise (e.g. endpoints STATEFUL didn't cover,
# or if stateful hasn't been (re)run). Loaded once, read-only -- llm_enrich never writes here.
_STATEFUL_REQ_PARAMS = None
def _stateful_req_params():
    global _STATEFUL_REQ_PARAMS
    if _STATEFUL_REQ_PARAMS is None:
        _STATEFUL_REQ_PARAMS = {}
        for p in ([os.environ["STATEFUL_REQ_PARAMS"]] if os.environ.get("STATEFUL_REQ_PARAMS") else []) + [
                   os.path.join(HERE, "..", "..", "stateful", "out", "req_params.json")]:
            if os.path.exists(p):
                try:
                    _STATEFUL_REQ_PARAMS = json.load(open(p))
                except Exception:
                    _STATEFUL_REQ_PARAMS = {}
                break
    return _STATEFUL_REQ_PARAMS

import capstone
from capstone.arm import ARM_OP_IMM, ARM_OP_REG, ARM_OP_MEM
from elftools.elf.elffile import ELFFile


class HttpdImage:
    def __init__(self, path):
        self.path = path
        self.elf = ELFFile(open(path, "rb"))
        self.f = open(path, "rb")
        # cache loadable segments (vaddr->file offset)
        self.segs = []
        for seg in self.elf.iter_segments():
            if seg["p_type"] == "PT_LOAD":
                self.segs.append((seg["p_vaddr"], seg["p_filesz"], seg["p_offset"]))
        self.md = capstone.Cs(capstone.CS_ARCH_ARM, capstone.CS_MODE_ARM)
        self.md.detail = True

    def read_vaddr(self, vaddr, n):
        for v, fsz, off in self.segs:
            if v <= vaddr < v + fsz:
                delta = vaddr - v
                avail = min(n, fsz - delta)
                self.f.seek(off + delta)
                return self.f.read(avail)
        return b""

    def read_cstr(self, vaddr, maxn=96):
        b = self.read_vaddr(vaddr, maxn)
        if not b:
            return None
        nul = b.find(b"\x00")
        if nul >= 0:
            b = b[:nul]
        if not b:
            return None
        try:
            s = b.decode("latin1")
        except Exception:
            return None
        # keep only reasonable printable strings
        if all(32 <= ord(c) < 127 or c in "\t" for c in s) and len(s) >= 2:
            return s
        return None

    def disasm_handler(self, addr, nbytes=0x160):
        """Disassemble up to nbytes at addr; return (text_lines, constants, strings)."""
        code = self.read_vaddr(addr, nbytes)
        lines = []
        consts = set()
        strings = []
        seen_str = set()
        for insn in self.md.disasm(code, addr):
            lines.append(f"0x{insn.address:x}:  {insn.mnemonic}\t{insn.op_str}")
            try:
                for op in insn.operands:
                    if op.type == ARM_OP_IMM:
                        v = op.imm & 0xFFFFFFFF
                        if 0 < v < 0x100000000:
                            consts.add(v)
            except Exception:
                pass
            # resolve LDR Rx, =literal (pc-relative) -> possible string pointer
            if insn.mnemonic.startswith("ldr") and "[pc" in insn.op_str:
                try:
                    # capstone gives mem operand with disp; compute literal pool addr
                    for op in insn.operands:
                        if op.type == ARM_OP_MEM and op.mem.base != 0:
                            pool = (insn.address + 8 + op.mem.disp) & ~3
                            raw = self.read_vaddr(pool, 4)
                            if len(raw) == 4:
                                ptr = struct.unpack("<I", raw)[0]
                                s = self.read_cstr(ptr)
                                if s and s not in seen_str:
                                    seen_str.add(s)
                                    strings.append(s)
                except Exception:
                    pass
            if insn.mnemonic in ("bx", "pop") and "pc" in insn.op_str and len(lines) > 12:
                break
        return lines, sorted(consts), strings[:24]


def build_context(endpoint, grammar, sinks, image):
    v = grammar[endpoint]
    addr = int(v.get("handler_addr", "0x0"), 16)
    lines, consts, strings = image.disasm_handler(addr) if addr else ([], [], [])
    # sinks whose nearest handler is this endpoint's handler
    hname = v.get("handler", "")
    my_sinks = [s for s in sinks if s.get("nearest_handler") == hname]
    stateful = _stateful_req_params().get(endpoint, {})
    webs_params = stateful.get("webs") or []
    params = webs_params if webs_params else v.get("params", [])
    params_source = "stateful_websGetVar" if webs_params else "layer2_grammar"
    return {
        "endpoint": endpoint,
        "url": v.get("url"),
        "handler": hname,
        "handler_addr": v.get("handler_addr"),
        "role": v.get("role"),
        "params": params,
        "params_source": params_source,   # which of the two sources above was used
        "params_precise": v.get("params_precise", []),
        "enums": v.get("enums", []),
        "reachable_sinks": v.get("reachable_sinks", 0),
        "cmd_exec_reachable": bool(v.get("cmd_exec_reachable")),
        "min_sink_dist": v.get("min_sink_dist"),
        "disasm": lines,
        "compare_constants": consts,
        "ref_strings": strings,
        "sink_summary": [{"sink": s["sink"], "arg": s.get("dangerous_arg"),
                          "cmd_exec": s.get("cmd_exec")} for s in my_sinks[:12]],
    }


if __name__ == "__main__":
    grammar = json.load(open(sys.argv[1] if len(sys.argv) > 1 else "engine/static_analysis/out/grammar.json"))
    sinks = json.load(open(sys.argv[2] if len(sys.argv) > 2 else "engine/static_analysis/out/sinks.json"))
    img = HttpdImage(os.environ.get("HTTPD", "rootfs/bin/httpd"))
    ep = sys.argv[3] if len(sys.argv) > 3 else "GetRouterStatus"
    ctx = build_context(ep, grammar, sinks, img)
    print(json.dumps({k: (v if k != "disasm" else v[:14]) for k, v in ctx.items()}, indent=1))

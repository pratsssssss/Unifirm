#!/usr/bin/env python3
"""Layer 2b: interface recovery (real routes + real form fields) from the stripped web-server binary.

    python3 -I engine/interface_recovery/recover.py <server ELF> <layer2 out dir> <target.env> <webroot dir|-> <out dir>

Adds to layer2 (whose files it only reads):
  1. ROUTES. The URL name a request must use is the string the server registers for each handler at start-up
     (GoAhead: websFormDefine("SetSysAutoRebbotCfg", formSetRebootTimer)), not the handler's symbol name. The
     registration function is found by its call pattern: the function called most often with a string argument
     plus a pointer to a function. Every (string, handler) pair at its call sites is a route.
  2. FIELDS. The function that reads one form field (GoAhead websGetVar(wp, "name", "default")) has no symbol in a
     stripped binary. It is found by its call pattern: the non-libc function that the most route handlers call with
     an identifier string in r1 and a string (the default) in r2. Its r1 strings in a handler and its callees (2 levels)
     are the handler's form fields, r2 the defaults.
  3. ENUMS. Constant operands of strcmp-like calls in the same code: values that open intra-handler branches.
  4. SINK DISTANCE for every route handler (call-graph BFS over layer2's edges, all modules), so the layer3 scheduler
     ranks the new endpoints like the old ones.
Writes <out>/routes.tsv, fields.json, grammar.json (layer3 format), dict.txt, seeds/, report.txt.
Nothing here is specific to one image: no addresses, no names of this firmware. AUTH_HEADER / URL_PREFIX come from
target.env (harness/web_harness/detect_target.py).
"""
import collections, importlib.util, json, os, re, sys
from urllib.parse import quote

HERE = os.path.dirname(os.path.abspath(__file__))
try:
    import capstone, elftools  # a system copy if the image has one
except ImportError:            # else layer2's vendored copies (engine/static_analysis/_pylibs, with libcapstone.so)
    sys.path.insert(0, os.path.join(HERE, "..", "static_analysis", "_pylibs"))
    import capstone, elftools
spec = importlib.util.spec_from_file_location("extract_cgi", os.path.join(HERE, "..", "static_analysis", "extract_cgi.py"))
X = importlib.util.module_from_spec(spec); spec.loader.exec_module(X)   # reuse layer2's ELF loader (read-only use)
from capstone.arm import (ARM_OP_IMM, ARM_OP_MEM, ARM_OP_REG, ARM_REG_PC, ARM_REG_R0, ARM_REG_R1, ARM_REG_R2,
                          ARM_REG_R3, ARM_REG_R12)

ELF, L2, TENV, WEBROOT, OUT = sys.argv[1:6]
os.makedirs(os.path.join(OUT, "seeds"), exist_ok=True)
env = {}
if os.path.exists(TENV):
    for l in open(TENV):
        m = re.match(r"^([A-Z_]+)=(.*)$", l.strip())
        if m: env[m.group(1)] = m.group(2).strip("'\"")
AUTH = env.get("AUTH_HEADER", "")
PREFIX = env.get("URL_PREFIX", "/goform/") or "/goform/"
s32 = X.s32
ARGS = (ARM_REG_R0, ARM_REG_R1, ARM_REG_R2, ARM_REG_R3)
LIBC = {"strcpy", "strncpy", "strcat", "strncat", "sprintf", "snprintf", "printf", "fprintf", "memcpy", "memset",
        "strcmp", "strncmp", "strcasecmp", "strncasecmp", "strstr", "strlen", "atoi", "strtol", "sscanf", "puts",
        "free", "malloc", "calloc", "system", "doSystemCmd", "popen", "syslog", "open", "fopen", "strchr", "strrchr"}
STRCMP = {"strcmp", "strncmp", "strcasecmp", "strncasecmp", "strstr"}
CMD = {"system", "doSystemCmd", "popen", "execve", "execl", "execlp", "execv", "execvp", "do_file_cmd", "twsystem"}
IDENT = re.compile(r"^[A-Za-z_][A-Za-z0-9_.\-\[\]]{0,47}$")
ROUTE = re.compile(r"^[A-Za-z0-9_][A-Za-z0-9_.\-]{0,63}$")

m = X.Mod(ELF, "server")
text_lo, text_hi = m.tb, m.tb + len(m.td)
# dynamic relocations: GOT slot -> symbol (a handler pointer is often a GOT slot filled at load time)
relsym = {}
for sec in m.elf.iter_sections():
    if sec.header["sh_type"] in ("SHT_REL", "SHT_RELA") and sec.name != ".rel.plt":
        symtab = m.elf.get_section(sec["sh_link"])
        for r in sec.iter_relocations():
            if r["r_info_sym"]:
                s = symtab.get_symbol(r["r_info_sym"])
                if s.name: relsym[r["r_offset"]] = s.name


def cstr0(a):
    """string at a, empty string allowed (a default of "" is common)."""
    if a is None: return None
    for b, d in m._rd:
        if b <= a < b + len(d):
            o = a - b; e = d.find(b"\0", o, o + 128)
            if e < 0: return None
            t = d[o:e]
            return t.decode("latin1") if all(32 <= c < 127 for c in t) else None
    return None


FUNCS = m.discover_funcs()                       # {addr: (name, size)}, layer2's own function discovery
FSET = set(FUNCS)


def is_entry(a):
    """a function prologue at a (functions only referenced by pointer are not in layer2's list)."""
    if not (text_lo <= a < text_hi) or a % 4: return False
    o = a - m.tb
    for ins in m.md.disasm(m.td[o:o + 4], a):
        return ins.mnemonic in ("push", "stmdb", "stmfd") or (ins.mnemonic == "mov" and ins.op_str == "ip, sp") \
            or (ins.mnemonic == "str" and ins.op_str.startswith("lr, [sp, #-4]!")) or ins.mnemonic == "sub" and ins.op_str.startswith("sp, sp")
    return False


def code_of(v):
    """function entry a value points to: the address itself, a GOT slot relocated to a symbol, or a word holding one."""
    if v is None: return None
    if (v & ~1) in FSET or is_entry(v & ~1): return v & ~1
    if v in relsym and relsym[v] in m.name2addr: return m.name2addr[relsym[v]] & ~1
    w = m.word(v)
    if w and ((w & ~1) in FSET or is_entry(w & ~1)): return w & ~1
    return None


def trace(addr, size):
    """register-tracked sweep (same model as layer2's sweep); yields (site, target, sym, [r0..r3 values])."""
    o = addr - m.tb
    if o < 0 or o >= len(m.td): return []
    reg, out = {}, []
    def val(rn):
        v = reg.get(rn)
        return v[1] & 0xffffffff if v and v[0] in ("abs", "lit") else None
    end = o + min(size, len(m.td) - o)

    def insns():                         # capstone stops at the first undecodable word (a literal pool): skip it
        pos = o
        while pos < end:
            last = None
            for ins in m.md.disasm(m.td[pos:end], m.tb + pos):
                last = ins; yield ins
            pos = (last.address - m.tb + last.size if last else pos) + 4   # skip the word it stopped at
    for ins in insns():
        mn, ops = ins.mnemonic, ins.operands
        if mn == "ldr" and len(ops) >= 2 and ops[0].type == ARM_OP_REG and ops[1].type == ARM_OP_MEM:
            mem, rd = ops[1].mem, ops[0].reg
            if mem.base == ARM_REG_PC:
                w = m.word(ins.address + 8 + mem.disp); reg[rd] = ("lit", w) if w is not None else None
            else:
                b = reg.get(mem.base)
                iv = reg.get(mem.index) if mem.index else ("lit", 0)
                if b and b[0] in ("abs", "lit") and iv and iv[0] in ("abs", "lit"):
                    slot = (b[1] + mem.disp + s32(iv[1])) & 0xffffffff
                    if slot in relsym and relsym[slot] in m.name2addr:
                        reg[rd] = ("abs", m.name2addr[relsym[slot]])
                    else:
                        w = m.word(slot); reg[rd] = ("lit", w) if w is not None else None
                else:
                    reg[rd] = None
        elif mn in ("add", "sub") and len(ops) == 3 and ops[0].type == ARM_OP_REG:
            rd, a1, a2 = ops[0].reg, ops[1], ops[2]
            if mn == "add" and a1.type == ARM_OP_REG and a1.reg == ARM_REG_PC and a2.type == ARM_OP_REG \
               and reg.get(a2.reg) and reg[a2.reg][0] == "lit":
                reg[rd] = ("abs", (ins.address + 8 + s32(reg[a2.reg][1])) & 0xffffffff)
            elif mn == "add" and a1.type == ARM_OP_REG and a2.type == ARM_OP_REG:
                b, off = reg.get(a1.reg), reg.get(a2.reg)
                if b and b[0] == "abs" and off and off[0] == "lit":
                    reg[rd] = ("abs", (b[1] + s32(off[1])) & 0xffffffff)
                elif off and off[0] == "abs" and b and b[0] == "lit":
                    reg[rd] = ("abs", (off[1] + s32(b[1])) & 0xffffffff)
                else:
                    reg[rd] = None
            elif a1.type == ARM_OP_REG and a2.type == ARM_OP_IMM and reg.get(a1.reg) and reg[a1.reg][0] in ("abs", "lit"):
                reg[rd] = ("abs", (reg[a1.reg][1] + (a2.imm if mn == "add" else -a2.imm)) & 0xffffffff)
            else:
                reg[rd] = None
        elif mn == "mov" and len(ops) == 2 and ops[0].type == ARM_OP_REG:
            reg[ops[0].reg] = reg.get(ops[1].reg) if ops[1].type == ARM_OP_REG else \
                (("imm", ops[1].imm) if ops[1].type == ARM_OP_IMM else None)
        elif mn == "movw" and len(ops) == 2:
            reg[ops[0].reg] = ("lit", ops[1].imm & 0xffff)
        elif mn == "movt" and len(ops) == 2:
            v = reg.get(ops[0].reg)
            reg[ops[0].reg] = ("lit", ((v[1] if v else 0) & 0xffff) | ((ops[1].imm & 0xffff) << 16))
        elif mn in ("bl", "blx"):
            tgt = ops[0].imm if ops and ops[0].type == ARM_OP_IMM else None
            if tgt is not None:
                out.append((ins.address, tgt & ~1, m.resolve_call(tgt), [val(r) for r in ARGS]))
            for rr in ARGS + (ARM_REG_R12,):
                reg[rr] = None
        elif ops and ops[0].type == ARM_OP_REG and mn not in ("str", "strb", "strh", "cmp", "cmn", "tst", "push", "stm"):
            reg[ops[0].reg] = None
    return out




def sizes(entries):
    """size of each function = distance to the next entry (no 16 KB cap: a registration routine can be longer)."""
    e = sorted(entries); return {a: (e[i + 1] if i + 1 < len(e) else text_hi) - a for i, a in enumerate(e)}


SIZE = sizes(FSET)
CALLS = {a: trace(a, SIZE[a]) for a in FSET}
# pass 2: functions that are only passed as pointers (handlers registered by address) become entries too
ptrs = {code_of(v) for c in CALLS.values() for _, _, sym, args in c for v in args} - {None} - FSET
if ptrs:
    FSET |= ptrs; SIZE = sizes(FSET)
    CALLS = {a: trace(a, SIZE[a]) for a in FSET}
FUNCS = {a: (m.addr2name.get(a, "sub_%x" % a), SIZE[a]) for a in FSET}
callees = {a: {t for _, t, _, _ in c if t in FSET} for a, c in CALLS.items()}

# ---- 1. registration function(s): (string, function pointer) at many call sites ----
pairs = collections.defaultdict(list)            # target -> [(route, handler)]
for a, calls in CALLS.items():
    for site, tgt, sym, args in calls:
        if sym in LIBC: continue
        strs = [cstr0(v) for v in args]
        fns = [code_of(v) for v in args]
        for i, s in enumerate(strs):
            if not s or not ROUTE.match(s): continue
            h = next((fns[j] for j in range(4) if j != i and fns[j]), None)
            if h: pairs[tgt].append((s, h)); break
regs = sorted(((t, p) for t, p in pairs.items() if len(p) >= 8), key=lambda x: -len(x[1]))
if not regs: sys.exit("layer2b: no registration function found (no call target with >= 8 (string, function) pairs)")
REG, routes = regs[0]
others = regs[1:4]
hname = lambda h: m.addr2name.get(h, "sub_%x" % h)
HANDLERS = {}
for r, h in routes: HANDLERS.setdefault(h, []).append(r)


def closure(roots, depth=2, stop=()):
    seen, fr = set(roots), set(roots)
    for _ in range(depth):
        fr = {c for f in fr for c in callees.get(f, ()) if c not in seen and c not in stop}
        seen |= fr
    return seen


# ---- 2. field getter: identifier in r1, string default in r2, called by many route handlers ----
score = collections.defaultdict(set)
for h in HANDLERS:
    for f in closure([h], 1, stop=set(HANDLERS) - {h}):
        for site, tgt, sym, args in CALLS.get(f, ()):
            if sym in LIBC or tgt == REG: continue
            s1, s2, s0 = cstr0(args[1]), cstr0(args[2]), cstr0(args[0])
            if s0 is None and s1 and IDENT.match(s1) and s2 is not None:
                score[tgt].add(h)
ranked = sorted(score.items(), key=lambda x: -len(x[1]))
GETTERS = [t for t, hs in ranked if len(hs) >= max(5, 0.25 * len(ranked[0][1]))] if ranked else []
GETSET = set(GETTERS)

# ---- 3./4. fields, defaults, enums, sink distance per handler ----
L2J = {}
for f in sorted(os.listdir(L2)):
    if f.endswith(".json") and f not in ("grammar.json", "sinks.json"):
        d = json.load(open(os.path.join(L2, f)))
        if isinstance(d, dict) and "edges" in d: L2J[f[:-5]] = d
SRV = next(n for n, d in L2J.items() if os.path.basename(d.get("path", "")) == os.path.basename(ELF))
exp = {}
for n, d in L2J.items():
    if n != SRV:
        for s, a in d["exports"].items(): exp.setdefault(s, (n, int(a, 16)))
cg = collections.defaultdict(set)
for n, d in L2J.items():
    for c, t in d["edges"]:
        src = (n, int(c, 16))
        if t.startswith("local:"): cg[src].add((n, int(t[6:], 16)))
        elif t.startswith("import:") and t[7:] in exp: cg[src].add(exp[t[7:]])
SINKS = json.load(open(os.path.join(L2, "sinks.json")))
sinkfun = collections.defaultdict(list)
for s in SINKS: sinkfun[(s["module"], int(s["func_off"], 16))].append(s)


def sink_info(h):
    dist, fr, seen, n, cmd = {}, [(SRV, h)], {(SRV, h)}, 0, False
    d = 0
    while fr and d < 12:
        nx = []
        for f in fr:
            for s in sinkfun.get(f, ()):
                n += 1; cmd |= bool(s.get("cmd_exec")) or s["sink"] in CMD
                dist.setdefault("min", d)
            for c in cg.get(f, ()):
                if c not in seen: seen.add(c); nx.append(c)
        fr, d = nx, d + 1
    return n, dist.get("min", -1), cmd


SETTERS = {"SetValue", "SetUrlValue", "SetCfmValue", "envram_set_value", "bcm_nvram_set", "nvram_set", "acosNvramConfig_set"}
fields, grammar = {}, {}
for h, rs in sorted(HANDLERS.items(), key=lambda x: x[1][0]):
    body = closure([h], 2, stop=(set(HANDLERS) - {h}) | {REG})
    fl, enums, setter = {}, set(), False
    for f in body:
        for site, tgt, sym, args in CALLS.get(f, ()):
            if tgt in GETSET:
                s1 = cstr0(args[1])
                if s1 and IDENT.match(s1): fl.setdefault(s1, cstr0(args[2]) or "")
            elif sym in STRCMP:
                for v in args[:2]:
                    s = cstr0(v)
                    if s and 1 <= len(s) <= 32 and "%" not in s: enums.add(s)
            elif sym in SETTERS:
                setter = True
    nsink, dmin, cmd = sink_info(h)
    fields[hname(h)] = {"addr": hex(h), "routes": rs, "fields": fl, "enums": sorted(enums)}
    for r in rs:
        low = r.lower()
        role = "auth" if any(w in low for w in ("login", "auth", "pwd", "password")) else \
            "setter" if setter or low.startswith("set") else "getter_action" if "get" in low else "action"
        key = re.sub(r"[^A-Za-z0-9_.-]", "_", r)
        grammar[key] = {"handler": hname(h), "handler_addr": hex(h), "kind": "goform", "url": PREFIX + r,
                        "params": list(fl), "params_precise": list(fl), "params_dynamic_hint": [],
                        "n_params": len(fl), "defaults": fl, "enums": sorted(enums), "role": role,
                        "reachable_sinks": nsink, "min_sink_dist": dmin, "cmd_exec_reachable": cmd, "source": "layer2b"}
# keep layer2's non-goform entries (asp) as they were
old = json.load(open(os.path.join(L2, "grammar.json")))
for k, v in old.items():
    if v.get("kind") != "goform" and k not in grammar: grammar[k] = v
json.dump(grammar, open(os.path.join(OUT, "grammar.json"), "w"), indent=1)
json.dump(fields, open(os.path.join(OUT, "fields.json"), "w"), indent=1)
with open(os.path.join(OUT, "routes.tsv"), "w") as f:
    for r, h in routes: f.write(f"{r}\t{hname(h)}\n")


# ---- seeds: one request per route with real fields (+ an enum variant), auth header from target.env ----
def guess(name):
    k = name.lower()
    for subs, v in ((("mask",), "255.255.255.0"), (("mac",), "00:11:22:33:44:55"), (("mtu",), "1500"),
                    (("dns", "gateway", "gw"), "192.168.0.1"), (("ip", "addr"), "192.168.0.100"),
                    (("port",), "80"), (("ssid",), "test_ssid"), (("pwd", "pass", "psk", "key"), "admin1234"),
                    (("url", "domain", "host", "server"), "www.example.com"), (("time", "date"), "12:00"),
                    (("en", "enable", "switch", "status"), "1"), (("mode", "type", "sec"), "0"),
                    (("name", "user"), "test"), (("list", "rule"), "1"), (("idx", "index", "num", "id"), "1")):
        if any(s in k for s in subs): return v
    return "1"


def req(url, body, auth=True):
    b = body.encode()
    hdr = f"POST {url} HTTP/1.1\r\nHost: 192.168.0.1\r\n" + (f"{AUTH}\r\n" if auth and AUTH else "") + \
        f"Content-Type: application/x-www-form-urlencoded\r\nContent-Length: {len(b)}\r\nConnection: close\r\n\r\n"
    return hdr.encode() + b


nseed = 0
for key, g in grammar.items():
    if g.get("source") != "layer2b": continue
    fl = g["defaults"]
    vals = {f: (d if d else guess(f)) for f, d in fl.items()}
    variants = [vals]
    if g["enums"] and fl:
        e = g["enums"]; variants.append({f: e[i % len(e)] for i, f in enumerate(fl)})
    for i, v in enumerate(variants):
        body = "&".join(f"{quote(f, safe='')}={quote(x, safe='')}" for f, x in v.items())
        open(os.path.join(OUT, "seeds", f"l2b_{key}_{i}.raw"), "wb").write(req(g["url"], body, g["role"] != "auth"))
        nseed += 1
    if g["role"] == "auth":   # pre-auth path also with the header
        open(os.path.join(OUT, "seeds", f"l2b_{key}_a.raw"), "wb").write(req(g["url"], "&".join(
            f"{quote(f, safe='')}={quote(x, safe='')}" for f, x in vals.items()), True)); nseed += 1
# web pages that are executed (.asp) and the entry pages, by GET
if WEBROOT != "-" and os.path.isdir(WEBROOT):
    for f in sorted(os.listdir(WEBROOT)):
        if f.endswith(".asp") or f in ("index.html", "login.html", "main.html"):
            open(os.path.join(OUT, "seeds", f"l2b_get_{f}.raw"), "wb").write(
                f"GET /{f} HTTP/1.1\r\nHost: 192.168.0.1\r\n{AUTH + chr(13) + chr(10) if AUTH else ''}Connection: close\r\n\r\n".encode())
            nseed += 1

# ---- dictionary: layer2's tokens + routes, field names, defaults, enums ----
lines = [x for x in open(os.path.join(L2, "dict.txt")).read().split("\n") if x] if os.path.exists(os.path.join(L2, "dict.txt")) else []
have = {x.split("=", 1)[1] for x in lines if "=" in x}
toks = [PREFIX + r for r, _ in routes] + sorted({f for v in fields.values() for f in v["fields"]}) + \
    sorted({d for v in fields.values() for d in v["fields"].values() if d}) + sorted({e for v in fields.values() for e in v["enums"]})
for t in dict.fromkeys(toks):
    if not t or len(t) > 64: continue
    esc = "".join(c if 32 <= ord(c) < 127 and c not in '"\\' else "\\x%02x" % ord(c) for c in t)
    if f'"{esc}"' in have: continue
    lines.append(f'l2b_{len(lines)}="{esc}"'); have.add(f'"{esc}"')
open(os.path.join(OUT, "dict.txt"), "w").write("\n".join(lines) + "\n")

nf = sum(1 for v in fields.values() if v["fields"])
rep = [f"layer2b on {ELF}",
       f"registration function: 0x{REG:x} ({hname(REG)}) with {len(routes)} (route, handler) pairs; other candidates: "
       + ", ".join(f"0x{t:x}({len(p)})" for t, p in others),
       f"route handlers: {len(HANDLERS)} functions, {len(routes)} routes",
       f"field getter(s): " + ", ".join(f"0x{t:x}({hname(t)}, {len(score[t])} handlers)" for t in GETTERS),
       f"handlers with >= 1 form field: {nf}/{len(HANDLERS)}; distinct field names: "
       f"{len({f for v in fields.values() for f in v['fields']})}; handlers with enums: {sum(1 for v in fields.values() if v['enums'])}",
       f"handlers reaching a sink: {sum(1 for g in grammar.values() if g.get('source') == 'layer2b' and g['reachable_sinks'])}; "
       f"reaching command exec: {sum(1 for g in grammar.values() if g.get('source') == 'layer2b' and g['cmd_exec_reachable'])}",
       f"grammar: {sum(1 for g in grammar.values() if g.get('source') == 'layer2b')} goform endpoints (+{len(grammar) - sum(1 for g in grammar.values() if g.get('source') == 'layer2b')} kept from layer2)",
       f"seeds: {nseed}  dict: {len(lines)} tokens  auth header: {AUTH or '(none)'}"]
open(os.path.join(OUT, "report.txt"), "w").write("\n".join(rep) + "\n")
print("\n".join(rep))

#!/usr/bin/env python3
"""
Layer 2 — Cross-library stitcher.

Merges the per-module extracts (httpd, libCfm, libcommon) into ONE call graph by
stitching dynamic-link seams at named symbol boundaries (import(foo) -> export(foo)),
then runs multi-source BFS from every /goform handler to every sink call site
(strcpy/sprintf/strcat/strncpy/snprintf/system/doSystemCmd/memcpy/vos_strcpy).

Emits:
  grammar.json : {endpoint: {handler, url, params[], n_params, min_sink_dist, cmd_exec_reachable}}
  sinks.json   : [{module, sink, callsite_off, func, dangerous_arg, nearest_handler, distance}]
All addresses are MODULE-RELATIVE (httpd EXEC vaddr == runtime addr; libs == offset
from the shared-object load base, resolved at runtime via /proc/self/maps by Layer 1).

Usage: python3 build_dispatch_maps.py out/httpd.json out/libCfm.json out/libcommon.json [out_dir]
"""
import sys, json, os
from collections import deque, defaultdict

SINKS = {"strcpy", "strncpy", "strcat", "strncat", "sprintf", "snprintf",
         "vsnprintf", "system", "doSystemCmd", "memcpy", "vos_strcpy", "do_file_cmd"}
CMD_EXEC = {"system", "doSystemCmd", "do_file_cmd"}

def load(paths):
    mods = {}
    for p in paths:
        m = json.load(open(p)); mods[m["module"]] = m
    return mods

def build(mods):
    # global export table: symbol -> (module, addr_int)
    gexport = {}
    for name, m in mods.items():
        for sym, a in m["exports"].items():
            gexport.setdefault(sym, (name, int(a, 16) & ~1))
    # nodes + adjacency  (node = "mod:0xADDR")
    adj = defaultdict(set)
    nodes = set()
    for name, m in mods.items():
        for fa in m["functions"]:
            nodes.add(f"{name}:{fa}")
        for caller, ref in m["edges"]:
            src = f"{name}:{caller}"; nodes.add(src)
            if ref.startswith("local:"):
                adj[src].add(f"{name}:{ref[6:]}")
            elif ref.startswith("import:"):
                sym = ref[7:]
                if sym in gexport:                      # cross-module stitch
                    em, ea = gexport[sym]
                    adj[src].add(f"{em}:{hex(ea)}")
                # sinks that are plain libc imports are handled via sink_calls list
    # handler sources (main module = the first file given; "httpd" for GoAhead)
    main = next(iter(mods))
    httpd = mods[main]
    sources = {f"{main}:{a}": nm for a, nm in httpd["handlers"].items()}
    # multi-source BFS: distance (call hops) + originating handler
    dist = {}; origin = {}
    dq = deque()
    for s, nm in sources.items():
        dist[s] = 0; origin[s] = nm; dq.append(s)
    while dq:
        u = dq.popleft()
        for v in adj.get(u, ()):
            if v not in dist:
                dist[v] = dist[u] + 1; origin[v] = origin[u]; dq.append(v)
    return gexport, adj, dist, origin

def main():
    args = [a for a in sys.argv[1:] if a.endswith(".json")]
    outdir = next((a for a in sys.argv[1:] if not a.endswith(".json")), "out")
    mods = load(args)
    gexport, adj, dist, origin = build(mods)
    main = next(iter(mods))
    httpd = mods[main]

    # ---- sinks.json : every sink call site across all modules, with distance ----
    sink_rows = []
    for name, m in mods.items():
        for sc in m["sink_calls"]:
            node = f"{name}:{sc['func_addr']}"
            d = dist.get(node)
            danger = sc["args"].get("r1") or sc["args"].get("r0") or sc["args"].get("r2")
            sink_rows.append({
                "module": name, "sink": sc["sink"],
                "callsite_off": sc["addr"], "func": sc["func"], "func_off": sc["func_addr"],
                "dangerous_arg": danger,
                "nearest_handler": origin.get(node),
                "distance": d if d is not None else -1,
                "cmd_exec": sc["sink"] in CMD_EXEC,
            })
    sink_rows.sort(key=lambda r: (r["distance"] if r["distance"] >= 0 else 1e9, not r["cmd_exec"]))

    # ---- per-handler reachable-sink stats for the scheduler ----
    # forward-reachable node set per handler (which sink sites each endpoint can hit)
    hsinks = defaultdict(lambda: {"n": 0, "min": 1e9, "cmd": False})
    # recompute per-handler reachability (small graph, do individual BFS)
    sink_nodes = defaultdict(list)  # node -> list of (sink, cmd)
    for name, m in mods.items():
        for sc in m["sink_calls"]:
            sink_nodes[f"{name}:{sc['func_addr']}"].append((sc["sink"], sc["sink"] in CMD_EXEC))
    for a, nm in httpd["handlers"].items():
        seen = {f"{main}:{a}"}; dq = deque([(f"{main}:{a}", 0)])
        while dq:
            u, dd = dq.popleft()
            for s, cmd in sink_nodes.get(u, ()):
                st = hsinks[nm]; st["n"] += 1; st["min"] = min(st["min"], dd); st["cmd"] = st["cmd"] or cmd
            for v in adj.get(u, ()):
                if v not in seen: seen.add(v); dq.append((v, dd + 1))

    # ---- grammar.json : endpoint -> handler + params + danger ----
    params = httpd["params"]
    grammar = {}
    for ep, info in httpd["endpoints"].items():
        nm = info["handler"]; st = hsinks.get(nm, {"n": 0, "min": 1e9, "cmd": False})
        pg = params.get(nm, {"precise": [], "candidates": [], "all": [], "enums": [], "role": "action"})
        grammar[ep] = {
            "handler": nm, "handler_addr": info["handler_addr"],
            "kind": info["kind"], "url": info["url"],
            "params": pg["all"], "params_precise": pg["precise"],
            "params_dynamic_hint": pg["candidates"], "n_params": len(pg["all"]),
            "enums": pg.get("enums", []), "role": pg.get("role", "action"),
            "reachable_sinks": st["n"],
            "min_sink_dist": (st["min"] if st["min"] < 1e9 else -1),
            "cmd_exec_reachable": st["cmd"],
        }

    os.makedirs(outdir, exist_ok=True)
    json.dump(grammar, open(os.path.join(outdir, "grammar.json"), "w"), indent=1)
    json.dump(sink_rows, open(os.path.join(outdir, "sinks.json"), "w"), indent=1)

    # ---- dict.txt : AFL -x dictionary from this firmware's grammar (URLs, HTTP tokens, parameter
    #      names, enum values). Applied to baseline and engine alike. ----
    toks = sorted({g["url"] for g in grammar.values() if g.get("url")}) \
        + ["0", "Connection", "Content-Length", "Content-Type", "Cookie", "GET", "HTTP/1.1", "Host", "POST",
           "application/x-www-form-urlencoded"] \
        + sorted({p for g in grammar.values() for p in g["params"]} | {e for g in grammar.values() for e in g["enums"]})
    seen_t, lines = set(), []
    for t in toks:
        if t in seen_t or not t or len(t) > 128:
            continue
        seen_t.add(t)
        esc = "".join(c if 32 <= ord(c) < 127 and c not in '"\\' else "\\x%02x" % ord(c) for c in t)
        lines.append(f'kw_{len(lines)}="{esc}"')
    open(os.path.join(outdir, "dict.txt"), "w").write("\n".join(lines) + "\n")

    # ---- verification report ----
    reach = [r for r in sink_rows if r["distance"] >= 0]
    allparams = sorted({p for v in params.values() for p in v["all"]})
    precise = sorted({p for v in params.values() for p in v["precise"]})
    print("=" * 64)
    print("LAYER 2 VERIFICATION REPORT")
    print("=" * 64)
    n_param_h = sum(1 for v in params.values() if v["all"])
    n_enum_h = sum(1 for v in params.values() if v.get("enums"))
    n_enum_vals = len({e for v in params.values() for e in v.get("enums", [])})
    roles = defaultdict(int)
    for g in grammar.values():
        roles[g.get("role", "action")] += 1
    print(f"endpoints (goform+asp)      : {len(grammar)}")
    print(f"handlers with >=1 param     : {n_param_h} / {len(httpd['handlers'])}")
    print(f"handlers with enum values   : {n_enum_h}  (unique enum tokens: {n_enum_vals})")
    print(f"endpoint roles              : {dict(roles)}")
    print(f"unique parameter keys       : {len(allparams)} (precise GetValue: {len(precise)})")
    print(f"sink call sites (all mods)  : {len(sink_rows)}  (handler-reachable: {len(reach)})")
    print(f"endpoints reaching a sink   : {sum(1 for g in grammar.values() if g['reachable_sinks'])}")
    print(f"endpoints reaching cmd-exec : {sum(1 for g in grammar.values() if g['cmd_exec_reachable'])}")
    for ep, hn in [("SetSpeedWan", "formSetSpeedWan"), ("WifiBasicSet", "formWifiBasicSet")]:
        g = grammar.get(ep, {})
        near = [r for r in sink_rows if r["nearest_handler"] == hn][:4]
        print(f"\n-- {ep} ({hn}) CVE target --")
        print(f"   url={g.get('url')} params({g.get('n_params')})={g.get('params')}")
        print(f"   reachable_sinks={g.get('reachable_sinks')} min_dist={g.get('min_sink_dist')} cmd_exec={g.get('cmd_exec_reachable')}")
        for r in near:
            print(f"   sink {r['sink']:10} dist={r['distance']} @{r['module']}:{r['callsite_off']} in {r['func']} arg={r['dangerous_arg']!r}")
    print(f"\nwrote {outdir}/grammar.json  {outdir}/sinks.json  {outdir}/dict.txt ({len(lines)} entries)")

if __name__ == "__main__":
    main()

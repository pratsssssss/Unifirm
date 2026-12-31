#!/usr/bin/env python3
"""Add adapter routes to layer2's grammar.json and dict.txt (adapters only; the default harness never runs this).

    python3 -I engine/static_analysis/add_routes.py <layer2 out dir> <routes.json>

routes.json = [{"name": "hedwig.cgi", "url": "/hedwig.cgi", "params": ["a", "b"]}, ...], written by
harness/adapters/<adapter>/routes.py from the image (CGI names, web form actions and their input names).
Servers whose handlers sit in a table (nvram adapter) or in another program (cgi adapter: cgibin) have no
form*/asp* exports, so layer2's own extract finds no endpoints there. Each route becomes one grammar
entry in the same format, kind "goform" (the kind layer3's seeds and mutator read). Endpoints that
layer2 found itself are kept as they are.
"""
import json
import os
import re
import sys

out, routes_path = sys.argv[1], sys.argv[2]
gpath = os.path.join(out, "grammar.json")
grammar = json.load(open(gpath)) if os.path.exists(gpath) else {}
routes = json.load(open(routes_path))
added = 0
for r in routes:
    key = re.sub(r"[^A-Za-z0-9_.-]", "_", r["name"]).strip("_")[:80] or "root"
    if key in grammar:
        continue
    low = r["name"].lower()
    role = "auth" if any(w in low for w in ("auth", "login", "session", "captcha")) else \
        "setter" if r.get("params") else "action"
    grammar[key] = {"handler": r["name"], "handler_addr": "0x0", "kind": "goform", "url": r["url"],
                    "params": r.get("params", []), "params_precise": [], "params_dynamic_hint": r.get("params", []),
                    "n_params": len(r.get("params", [])), "enums": [], "role": role,
                    "reachable_sinks": 0, "min_sink_dist": -1, "cmd_exec_reachable": False}
    added += 1
json.dump(grammar, open(gpath, "w"), indent=1)

# dictionary: keep layer2's tokens, add route URLs and parameter names
dpath = os.path.join(out, "dict.txt")
lines = open(dpath).read().split("\n") if os.path.exists(dpath) else []
lines = [x for x in lines if x]
have = {x.split("=", 1)[1] for x in lines if "=" in x}
toks = [r["url"] for r in routes] + sorted({p for r in routes for p in r.get("params", [])})
for t in dict.fromkeys(toks):
    if not t or len(t) > 128:
        continue
    esc = "".join(c if 32 <= ord(c) < 127 and c not in '"\\' else "\\x%02x" % ord(c) for c in t)
    if f'"{esc}"' in have:
        continue
    lines.append(f'kw_{len(lines)}="{esc}"'); have.add(f'"{esc}"')
open(dpath, "w").write("\n".join(lines) + "\n")
print(f"add_routes: {added} routes added, grammar now {len(grammar)} endpoints, dict {len(lines)} tokens")

#!/usr/bin/env python3
"""STATEFUL Phase 1 -- per-endpoint execution profile.

For every goform endpoint, deliver ONE request (getter = bare GET so it reads only
NVRAM state, never its own request params; setter = POST with its grammar params)
behind the primed login session, and record from EXECUTION:
  * resolved runtime keys READ   (firmware GetValue, sub==1)
  * resolved runtime keys WRITTEN (firmware SetValue, sub==1)
  * nvram_match / verify_value keys (gate observations)
  * HTTP response class
  * firmware edge count + the showmap map tag (edge set cached on disk)

Writes out/endpoint_profiles.json  and caches edge sets as work/map_<tag>.txt.
"""
import json, os, sys, time
import stateful_lib as T

GRAMMAR = json.load(open(os.path.join(T.L2, "grammar.json")))
GOFORM  = {k: v for k, v in GRAMMAR.items() if v.get("kind") == "goform"}
REQP    = json.load(open(os.path.join(T.OUTD, "out", "req_params.json")))

ONLY = set(sys.argv[1:])  # optional subset for quick testing

def resolved_keys(events, op):
    """keys for firmware op at sub>=1 (exclude the login prelude sub 0)."""
    ks = []
    for o, sub, key, val, extra in events:
        if o == op and sub >= 1 and key:
            ks.append(key)
    # dedupe preserving order
    seen = set(); out = []
    for k in ks:
        if k not in seen: seen.add(k); out.append(k)
    return out

def setter_params(name, meta):
    """Prefer the EXECUTION-relevant request param names recovered from
    websGetVar call sites; fall back to grammar params."""
    rp = REQP.get(name, {})
    webs = rp.get("webs", [])
    if webs: return webs
    return [p for p in meta.get("params", []) if p and " " not in p]

def build_input(name, meta, strip=False):
    url = meta["url"]
    role = meta.get("role")
    # Sources (setters / actions): POST the real request params so the handler
    # takes its write path. Targets (getter_action): bare GET so reads reflect
    # pure NVRAM state (no self-set request params) -> clean cross-request signal.
    if role in ("setter", "action"):
        return T.build_setter(url, setter_params(name, meta), strip_values=strip)
    return T.build_getter(url)

def main():
    profiles = {}
    names = sorted(GOFORM)
    if ONLY: names = [n for n in names if n in ONLY]
    t0 = time.time()
    for i, name in enumerate(names):
        meta = GOFORM[name]
        inp = build_input(name, meta)
        tag = T.tag_for("prof|" + name)
        events, resp = T.run_log(inp, tag)
        edges = T.run_map(inp, tag)
        prof = {
            "url": meta["url"],
            "role": meta.get("role"),
            "handler": meta.get("handler"),
            "resp": resp,
            "r_keys": resolved_keys(events, "R"),
            "w_keys": resolved_keys(events, "W"),
            "m_keys": resolved_keys(events, "M"),
            "v_keys": resolved_keys(events, "V"),
            "n_edges": len(edges),
            "map_tag": tag,
        }
        profiles[name] = prof
        if (i+1) % 10 == 0 or ONLY:
            print("  [%3d/%3d] %-26s resp=%-4s R=%-3d W=%-3d edges=%d"
                  % (i+1, len(names), name, resp, len(prof["r_keys"]),
                     len(prof["w_keys"]), prof["n_edges"]))
    out = os.path.join(T.OUTD, "out", "endpoint_profiles.json")
    json.dump(profiles, open(out, "w"), indent=1)
    print("wrote %s (%d endpoints) in %.1fs" % (out, len(profiles), time.time()-t0))

if __name__ == "__main__":
    main()

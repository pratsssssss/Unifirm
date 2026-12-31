#!/usr/bin/env python3
"""STATEFUL Phase 2/3/4 -- build the execution-inferred state automaton AND the
multi-request sequence seeds, all confirmed by afl-showmap.

A sequence seq = R1;...;Rk (last Rk = target getter T, earlier = setters) is a
CONFIRMED transition/seed iff:
  (over constituents)  new_seq  = edges(seq) \ U_i edges(Ri alone)        is nonempty
  (over neutral N;..;T) controlled = new_seq \ new_ctrl                    is nonempty
      where new_ctrl = edges(N;..;T) \ edges(N) \ edges(T)  with every setter
      replaced by the neutral GET N (GetRouterStatus, which writes no NVRAM).
Each seq also records the RESOLVED runtime keys that actually propagate cross
sub-request (observed in the STATEFUL event log), and a value-dependence label
from comparing the value-stripped setters (S0).

Writes: out/state_machine.json, out/value_dependence.json, seeds/*.bin,
        out/seeds_manifest.json.
"""
import json, os, time, glob
import stateful_lib as T

PROF = json.load(open(os.path.join(T.OUTD, "out", "endpoint_profiles.json")))
GRAM = json.load(open(os.path.join(T.L2, "grammar.json")))
REQP = json.load(open(os.path.join(T.OUTD, "out", "req_params.json")))
NEUTRAL = "GetRouterStatus"
SEEDDIR = os.path.join(T.OUTD, "seeds")
os.makedirs(SEEDDIR, exist_ok=True)

N_req = T.endpoint_request(NEUTRAL)
N_e   = T.run_map_cached(N_req)

def crossreq_keys(events):
    """resolved keys read by the LAST sub-request from an EARLIER sub -> genuine
    cross-request Set->Get propagation. returns {key:{set_by_sub,value}}."""
    if not events: return {}
    mx = max(s for (_o, s, *_r) in events)
    if mx < 2: return {}
    out = {}
    for o, sub, key, val, extra in events:
        if o == "R" and sub == mx and 1 <= extra < mx and key:
            out[key] = {"set_by_sub": extra, "value": val}
    return out

def req_of(name, strip=False, overrides=None, force_post=False):
    r = T.endpoint_request(name, strip_values=strip, overrides=overrides)
    if force_post and r[:4] == b"GET ":
        # force POST framing for a writer so the pipeline re-arms for the next sub
        params = REQP.get(name, {}).get("webs", []) or \
                 [p for p in GRAM[name].get("params", []) if p and " " not in p] or ["x"]
        r = T.build_setter(GRAM[name]["url"], params, strip_values=strip)
    return r

def validate(seq_reqs, setter_names, target_name):
    """returns dict with gain metrics + runtime keys, or None if delivery failed."""
    seq = T.concat(*seq_reqs)
    ev, resp = T.run_log(seq, "seq_" + T.tag_for(repr(setter_names)+target_name+str(len(seq))))
    if not ev: return None
    mx = max(s for (_o, s, *_r) in ev)
    if mx < len(seq_reqs):          # not all sub-requests were delivered/executed
        return None
    crp = crossreq_keys(ev)
    seq_e = T.run_map_cached(seq)
    U = set()
    for r in seq_reqs:
        U |= T.run_map_cached(r)
    new_seq = seq_e - U
    # neutral control: replace every setter with N, keep the target
    ctrl_reqs = [N_req] * (len(seq_reqs) - 1) + [seq_reqs[-1]]
    ctrl_e = T.run_map_cached(T.concat(*ctrl_reqs))
    T_e = T.run_map_cached(seq_reqs[-1])
    new_ctrl = ctrl_e - N_e - T_e
    controlled = new_seq - new_ctrl
    return {"resp": resp, "crp": crp, "new_seq": len(new_seq),
            "controlled": len(controlled), "mx": mx}

def value_dep(seq_reqs, setter_names, target_name, base_controlled):
    """strip all setter values, recompute controlled gain."""
    stripped = [req_of(n, strip=True, force_post=True) for n in setter_names] + [seq_reqs[-1]]
    v = validate(stripped, setter_names, target_name)
    g0 = v["controlled"] if v else 0
    vdep = base_controlled > 0 and g0 <= max(1, base_controlled // 2)
    return vdep, g0

# ---- writers that actually write NVRAM, and the targets that read their keys ----
writers = {k: set(v["w_keys"]) for k, v in PROF.items() if v["w_keys"]}
key_readers = {}
for ep, v in PROF.items():
    for k in v["r_keys"]:
        key_readers.setdefault(k, set()).add(ep)

# which writers support a following sub-request (first-request compatible)
WOK = []
for s in sorted(writers):
    probe = validate([req_of(s, force_post=True), N_req], [s], NEUTRAL)
    if probe and probe["mx"] >= 2:
        WOK.append(s)
print("writers that pipeline a following request:", WOK)

# salient param to vary, per setter (for value-variant seeds)
def salient(s):
    webs = REQP.get(s, {}).get("webs", [])
    for pref in ("security", "ssid", "channel", "bandwidth", "mode", "enable", "en"):
        for w in webs:
            if pref in w.lower(): return w
    return webs[0] if webs else None
VALS = {"security": ["wpapsk","wpa2psk","wep","none"], "ssid":["ALPHA","BRAVO"],
        "channel":["1","6","11"], "bandwidth":["0","1","2"], "default":["1","0","8"]}
def val_choices(param):
    p = param.lower()
    for k in ("security","ssid","channel","bandwidth"):
        if k in p: return VALS[k]
    return VALS["default"]

transitions = []
seeds = []
vdep_rows = []
seen_sig = set()
tid = 0

def add_seq(setter_names, target, label, overrides_list=None):
    global tid
    setter_reqs = []
    for i, s in enumerate(setter_names):
        ov = overrides_list[i] if overrides_list else None
        setter_reqs.append(req_of(s, overrides=ov, force_post=True))
    seq_reqs = setter_reqs + [req_of(target)]
    sig = (tuple(setter_names), target, label)
    if sig in seen_sig: return None
    res = validate(seq_reqs, setter_names, target)
    if not res: return None
    if res["new_seq"] <= 0 or res["controlled"] <= 0: return None
    seen_sig.add(sig)
    tid += 1
    vdep, g0 = value_dep(seq_reqs, setter_names, target, res["controlled"])
    rtkeys = sorted(res["crp"].keys())
    entry = {
        "id": "TR%03d" % tid, "kind": ("chain" if len(setter_names) > 1 else "pair"),
        "setters": setter_names, "setter_urls": [GRAM[s]["url"] for s in setter_names],
        "setter_request_params": {s: REQP.get(s, {}).get("webs", []) for s in setter_names},
        "target": target, "target_url": GRAM[target]["url"],
        "label": label,
        "runtime_keys": rtkeys,
        "crossreq_propagation": res["crp"],
        "unlocked_edges_over_constituents": res["new_seq"],
        "state_dependent_edges_over_neutral": res["controlled"],
        "response_target": res["resp"],
        "value_dependent": vdep,
        "value_dependence": {"controlled_gain_with_value": res["controlled"],
                              "controlled_gain_without_value": g0},
        "n_subrequests": len(seq_reqs),
    }
    transitions.append(entry)
    # write the seed
    fname = "seq%03d_%s__%s%s.bin" % (tid, "_".join(setter_names)[:40], target[:24],
                                      ("__" + label if label else ""))
    path = os.path.join(SEEDDIR, fname)
    open(path, "wb").write(T.concat(*seq_reqs))
    seeds.append({"id": entry["id"], "file": fname, "setters": setter_names,
                  "target": target, "label": label,
                  "unlocked_over_constituents": res["new_seq"],
                  "state_dependent_over_neutral": res["controlled"],
                  "runtime_keys": rtkeys})
    vdep_rows.append({"id": entry["id"], "setters": setter_names, "target": target,
                      "label": label, "value_dependent": vdep,
                      "gain_with_value": res["controlled"], "gain_without_value": g0})
    print("  [%s] %-34s -> %-18s %-8s subs=%d keys=%d gain=%d ctrl=%d vdep=%s"
          % (entry["id"], "+".join(setter_names), target, label, len(seq_reqs),
             len(rtkeys), res["new_seq"], res["controlled"], vdep))
    return entry

t0 = time.time()
print("\n=== pair transitions (setter -> target) ===")
for s in WOK:
    targets = sorted({t for k in writers[s] for t in key_readers.get(k, set()) if t != s})
    for t in targets:
        add_seq([s], t, "")

print("\n=== value-variant seeds ===")
for s in WOK:
    sp = salient(s)
    if not sp: continue
    targets = sorted({t for k in writers[s] for t in key_readers.get(k, set()) if t != s})
    if not targets: continue
    t = targets[0]
    for v in val_choices(sp):
        add_seq([s], t, "val_%s_%s" % (sp, v), overrides_list=[{sp: v}])

print("\n=== composite chain transitions (two setters -> target) ===")
import itertools
for s1, s2 in itertools.permutations(WOK, 2):
    common = sorted({t for k in (writers[s1] | writers[s2])
                     for t in key_readers.get(k, set()) if t not in (s1, s2)})
    for t in common[:6]:
        add_seq([s1, s2], t, "")

print("\n=== triple chains (three setters -> target) ===")
for combo in itertools.permutations([w for w in WOK], 3):
    s1, s2, s3 = combo
    common = sorted({t for k in (writers[s1] | writers[s2] | writers[s3])
                     for t in key_readers.get(k, set()) if t not in combo})
    for t in common[:4]:
        add_seq([s1, s2, s3], t, "")
    if len(transitions) >= 80: break

# ---- states ----
states = {"S_default": {"id": "S_default", "desc": "factory/login defaults; no setter applied"}}
for e in transitions:
    sid = "S_after_" + "+".join(e["setters"])
    states[sid] = {"id": sid, "setters": e["setters"],
                   "established_runtime_keys": sorted({k for s in e["setters"] for k in writers.get(s, [])})}

sm = {
    "meta": {
        "target": "AC15 /bin/httpd (ARMv7 uClibc, stripped)",
        "method": "execution-inferred (STATEFUL): afl-showmap firmware edges + LD_PRELOAD "
                  "resolved-key event log under the desock rehost harness; synthetic edges OFF, "
                  "grad.so outside/absent from INST_RANGES",
        "neutral_control": NEUTRAL,
        "inst_ranges": T.INST_RANGES,
        "writers_pipelined": WOK,
        "n_states": len(states), "n_transitions": len(transitions),
        "n_value_dependent": sum(1 for x in transitions if x["value_dependent"]),
        "n_pair": sum(1 for x in transitions if x["kind"] == "pair"),
        "n_chain": sum(1 for x in transitions if x["kind"] == "chain"),
    },
    "states": list(states.values()),
    "transitions": transitions,
}
json.dump(sm, open(os.path.join(T.OUTD, "out", "state_machine.json"), "w"), indent=1)
json.dump({"neutral": NEUTRAL, "rows": vdep_rows,
           "n_value_dependent": sum(1 for r in vdep_rows if r["value_dependent"])},
          open(os.path.join(T.OUTD, "out", "value_dependence.json"), "w"), indent=1)
json.dump({"n_seeds": len(seeds), "seeds": seeds},
          open(os.path.join(T.OUTD, "out", "seeds_manifest.json"), "w"), indent=1)

print("\n==== SUMMARY ====")
print("transitions:", len(transitions), " (pairs=%d chains=%d)"
      % (sm["meta"]["n_pair"], sm["meta"]["n_chain"]))
print("value-dependent transitions:", sm["meta"]["n_value_dependent"])
print("seeds written:", len(seeds), "->", SEEDDIR)
print("states:", len(states))
print("elapsed %.1fs" % (time.time() - t0))

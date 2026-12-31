#!/usr/bin/env python3
"""Relabel value-dependence from the already-collected S;T vs S0;T vs N;T gains
(no re-run). A transition is VALUE-DEPENDENT when a meaningful fraction of its
state-unlocked edges vanish once the setter's value is stripped:
    value_sensitivity = (gain_with_value - gain_without_value) / gain_with_value
    value_dependent    = sensitivity >= 0.30 AND (with - without) >= 10
Also tags 'presence_only' (nothing vanishes) vs 'partial'. Pure data relabel."""
import json, os
HERE = os.environ.get("STATEFUL_OUT", os.path.dirname(os.path.abspath(__file__)))

def classify(w, wo):
    if w <= 0: return 0.0, "no_gain"
    d = w - wo
    s = d / w
    if s >= 0.30 and d >= 10: return s, "value_dependent"
    if d > 0: return s, "partial"
    return (s if s < 0 else 0.0), "presence_only"

vd = json.load(open(os.path.join(HERE, "out", "value_dependence.json")))
nvd = 0; npart = 0
for r in vd["rows"]:
    w, wo = r["gain_with_value"], r["gain_without_value"]
    s, cls = classify(w, wo)
    r["value_sensitivity"] = round(s, 3)
    r["class"] = cls
    r["value_dependent"] = (cls == "value_dependent")
    nvd += r["value_dependent"]; npart += (cls == "partial")
vd["n_value_dependent"] = nvd
vd["n_partial"] = npart
vd["definition"] = "value_dependent iff (with-without)/with >= 0.30 and (with-without) >= 10 state-dependent edges"
json.dump(vd, open(os.path.join(HERE, "out", "value_dependence.json"), "w"), indent=1)

sm = json.load(open(os.path.join(HERE, "out", "state_machine.json")))
by = {}
for r in vd["rows"]:
    by[(tuple(r["setters"]), r["target"], r["label"])] = r
for t in sm["transitions"]:
    key = (tuple(t["setters"]), t["target"], t.get("label", ""))
    r = by.get(key)
    if r:
        t["value_dependent"] = r["value_dependent"]
        t["value_dependence"]["value_sensitivity"] = r["value_sensitivity"]
        t["value_dependence"]["class"] = r["class"]
sm["meta"]["n_value_dependent"] = sum(1 for t in sm["transitions"] if t["value_dependent"])
sm["meta"]["n_partially_value_dependent"] = npart
json.dump(sm, open(os.path.join(HERE, "out", "state_machine.json"), "w"), indent=1)

print("value_dependent:", nvd, " partial:", npart, " total rows:", len(vd["rows"]))
print("\nvalue-dependent transitions:")
for r in vd["rows"]:
    if r["value_dependent"]:
        print("  %-34s -> %-18s %-16s with=%d without=%d sens=%.2f"
              % ("+".join(r["setters"]), r["target"], r["label"] or "-",
                 r["gain_with_value"], r["gain_without_value"], r["value_sensitivity"]))

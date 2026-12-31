#!/usr/bin/env python3
"""malformed_smoke.py -- bounded, seeded random-corruption smoke test (NOT fuzzing).

    python3 malformed_smoke.py <seeds_dir> <out_dir> [--n 100] [--seed 4242]

For each of S01, S02, S03 it writes <n> mutants: 1-16 random bytes overwritten
inside the boot sector or the $MFT records (raw bytes, fixups NOT rebuilt), then
runs them all through validate_ntfs.py (read-only, P4 sandbox, timeout 120 s).
It answers one question for U1: do malformed images crash or hang the target,
or are they rejected cleanly? Results: <out_dir>/smoke.json and a summary.
"""
import argparse
import json
import os
import random
import subprocess
import sys
from collections import Counter

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import ntfs_layout as L  # noqa: E402


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("seeds")
    ap.add_argument("out")
    ap.add_argument("--n", type=int, default=100)
    ap.add_argument("--seed", type=int, default=4242)
    a = ap.parse_args()
    rng = random.Random(a.seed)
    mut = os.path.join(a.out, "mutants")
    os.makedirs(mut, exist_ok=True)
    meta = {}
    for s in ("S01_minimal", "S02_multi", "S03_index_alloc"):
        base = open(os.path.join(a.seeds, s + ".img"), "rb").read()
        v = L.Volume(base)
        mft_lo = v.mft_off
        mft_hi = mft_lo + sum(ln for _, _, ln in v.mft_runs) * v.boot.cluster
        for i in range(a.n):
            img = bytearray(base)
            region = "boot" if rng.random() < 0.2 else "mft"
            lo, hi = (0, 512) if region == "boot" else (mft_lo, mft_hi)
            offs = [rng.randrange(lo, hi) for _ in range(rng.randint(1, 16))]
            for o in offs:
                img[o] = rng.randrange(256)
            name = f"{s[:3]}_{i:03d}_{region}"
            open(os.path.join(mut, name + ".img"), "wb").write(img)
            meta[name] = {"seed": s, "region": region, "offsets": [hex(o) for o in offs]}
    res_json = os.path.join(a.out, "validate.json")
    subprocess.run([sys.executable, os.path.join(HERE, "validate_ntfs.py"), os.path.join(a.out, "scratch"),
                    *sorted(os.path.join(mut, f) for f in os.listdir(mut)), "--json", res_json],
                   stdout=subprocess.DEVNULL, check=True)
    res = json.load(open(res_json))["results"]
    rcs = Counter(x["rc"] for x in res)
    abnormal = [x["image"] for x in res if x["rc"] >= 124 or x["rc"] in (139, 134, 132, 136)]
    nondet = [x["image"] for x in res if not x["deterministic_output"]]
    modified = [x["image"] for x in res if x["modified_by_target"]]
    summary = {"mutants": len(res), "rng_seed": a.seed, "rc_histogram": dict(sorted(rcs.items())),
               "crash_or_timeout": abnormal, "nondeterministic": nondet, "modified_by_target": modified,
               "max_ms": max(x["ms"] for x in res), "mean_ms": round(sum(x["ms"] for x in res) / len(res), 1)}
    json.dump({"summary": summary, "mutants": meta}, open(os.path.join(a.out, "smoke.json"), "w"), indent=1)
    print(json.dumps(summary, indent=1))


if __name__ == "__main__":
    main()

#!/usr/bin/env python3
"""validate_ntfs.py -- run chkufsd (/bin/chkntfs) on NTFS images, inside the P4 sandbox.

    python3 validate_ntfs.py <scratch_dir> <img> [<img> ...] [--args "-f"] [--json out.json]

Each image is copied into <scratch_dir> (the sandbox's only persistent writable
dir, mounted at /mnt) and checked from a private copy in the sandbox tmpfs, so
the given image files are never opened by the target. Default mode is
READ-ONLY (no -f). For every image it records: exit code, wall time, the
verdict lines (progress percentages stripped), whether the copy the target saw
was modified, and whether stdout+stderr are identical on a second run
(determinism). Repair mode is only used when --args contains -f, and always on
the sandbox's private copy.

Exit codes seen for this build (U1): 1 clean ("No repairs were necessary"),
5 errors found, 9 not NTFS / unknown filesystem, 254 usage or open error.
"""
import argparse
import hashlib
import json
import os
import re
import shutil
import subprocess
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
REPO = os.path.abspath(os.path.join(HERE, "..", ".."))
SANDBOX = os.path.join(REPO, "unmkpkg", "p4", "scripts", "sandbox.sh")

RUNNER = r"""#!/bin/bash
# runs INSIDE sandbox.sh ; /mnt = scratch dir
T="$NONNET_ROOTFS/bin/chkntfs"; Q=/usr/bin/qemu-arm
PFX="$1"; ARGS="$2"
cd /tmp
for f in /mnt/in/*.img; do
  b=$(basename "$f" .img)
  cp "$f" /tmp/v.img; s0=$(sha256sum < /tmp/v.img | cut -c1-64)
  st=$(date +%s%N)
  timeout 120 $Q "$T" $PFX /tmp/v.img $ARGS > /tmp/o1 2>&1; rc=$?
  en=$(date +%s%N)
  s1=$(sha256sum < /tmp/v.img | cut -c1-64)
  [ "$s0" != "$s1" ] && cp /tmp/v.img "/mnt/out/$b.after.img"
  cp "$f" /tmp/v.img
  timeout 120 $Q "$T" $PFX /tmp/v.img $ARGS > /tmp/o2 2>&1; rc2=$?
  same=0; cmp -s /tmp/o1 /tmp/o2 && [ "$rc" = "$rc2" ] && same=1
  cp /tmp/o1 "/mnt/out/$b.out"
  printf '%s\t%s\t%s\t%s\t%s\t%s\n' "$b" "$rc" "$(( (en-st)/1000000 ))" "$s0" "$s1" "$same" >> /mnt/out/results.tsv
done
"""

NOISE = re.compile(r"^(WARNING!\s+f parameter|Running chkufsd in read-only|Checking Volume|\s*$)")


def verdict_lines(text):
    text = re.sub(r"\d+%", "", text)
    return [l.rstrip() for l in text.splitlines() if not NOISE.match(l)]


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("scratch")
    ap.add_argument("images", nargs="+")
    ap.add_argument("--args", default="", help="arguments after the input path (legacy U1 form)")
    ap.add_argument("--prefix-arg", action="append", default=[], help="one argument before the input path; repeat for router argv order")
    ap.add_argument("--json", default=None)
    a = ap.parse_args()
    if "-f" in a.args.split() or "-f" in a.prefix_arg:
        print("NOTE: repair mode (-f) -- runs on private sandbox copies only")
    scratch = os.path.abspath(a.scratch)
    probe = scratch
    while not os.path.exists(probe):
        parent = os.path.dirname(probe)
        if parent == probe:
            break
        probe = parent
    if subprocess.run(["git", "-C", probe, "rev-parse", "--is-inside-work-tree"],
                      stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL).returncode == 0:
        sys.exit(f"refusing scratch directory inside Git worktree: {scratch}")
    if os.path.exists(scratch):
        if not os.path.isdir(scratch) or os.listdir(scratch):
            sys.exit(f"refusing to overwrite non-empty scratch directory: {scratch}")
    os.makedirs(os.path.join(scratch, "in"), exist_ok=True)
    os.makedirs(os.path.join(scratch, "out"), exist_ok=True)
    for p in a.images:
        shutil.copy(p, os.path.join(scratch, "in", os.path.basename(p)))
    open(os.path.join(scratch, "run.sh"), "w").write(RUNNER)
    env = dict(os.environ, NONNET_CAMPAIGN_DIR=scratch)
    r = subprocess.run([SANDBOX, "/bin/bash", "/mnt/run.sh", " ".join(a.prefix_arg), a.args], env=env,
                       stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)
    subprocess.run("rmdir /tmp/sandbox.* 2>/dev/null", shell=True)
    res_path = os.path.join(scratch, "out", "results.tsv")
    if not os.path.exists(res_path):
        sys.exit("sandbox run produced no results:\n" + r.stdout[-2000:])
    results = []
    for line in open(res_path):
        name, rc, ms, s0, s1, same = line.rstrip("\n").split("\t")
        out = open(os.path.join(scratch, "out", name + ".out"), errors="replace").read()
        src = next(p for p in a.images if os.path.basename(p) == name + ".img")
        results.append({"image": name, "rc": int(rc), "ms": int(ms),
                        "input_sha256": hashlib.sha256(open(src, "rb").read()).hexdigest(),
                        "modified_by_target": s0 != s1, "deterministic_output": same == "1",
                        "verdict": verdict_lines(out)})
    for x in results:
        tail = " | ".join(x["verdict"][-4:])
        print(f"{x['image']:34s} rc={x['rc']:<3d} {x['ms']:5d}ms modified={x['modified_by_target']!s:5s} "
              f"det={x['deterministic_output']!s:5s} :: {tail[:170]}")
    if a.json:
        json.dump({"args": a.args, "prefix_args": a.prefix_arg, "results": results}, open(a.json, "w"), indent=1)


if __name__ == "__main__":
    main()

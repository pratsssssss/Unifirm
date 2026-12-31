#!/usr/bin/env python3
"""ntfs_seedgen.py -- reproducible NTFS seed images for chkufsd fuzzing (U1).

    python3 ntfs_seedgen.py <out_dir> [--only S01,S02] [--work <dir>]

Every seed is a fixed spec (below): mkntfs parameters plus a deterministic
content tree. Images are built with standard tools only:

  1. a zero-filled file of the spec's size;
  2. mkntfs -F -q -T <params>, run under libfaketime frozen at FIXED_TIME
     (mkntfs otherwise seeds serials/GUIDs from the clock: measured, two
     unpinned runs 3 s apart differed in 1064 bytes);
  3. content written through ntfs-3g (FUSE) inside an unprivileged user+mount
     namespace, in the foreground (-o no_detach) so unmount completes the write.
     ntfs-3g is given LD_PRELOAD=setgroups shim + libfaketime: the shim makes
     setgroups() succeed (it is denied in an unprivileged namespace and ntfs-3g
     only uses it to drop supplementary groups); libfaketime freezes the
     timestamps ntfs-3g writes.

File contents come from random.Random(<spec seed>), so a spec always yields
the same bytes. Writes <out_dir>/<id>.img and <out_dir>/manifest.json
(size, parameters, content summary, metadata found, command, sha256).
Never touches the firmware or rootfs. Requires: mkntfs, ntfs-3g, libfaketime,
unshare (util-linux), gcc.
"""
import argparse
import hashlib
import json
import os
import random
import shutil
import subprocess
import sys
import time

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import ntfs_layout  # noqa: E402

FIXED_TIME = "2026-01-01 00:00:00"
LIBFAKETIME = "/usr/lib/x86_64-linux-gnu/faketime/libfaketime.so.1"
MIB = 1024 * 1024

SHIM_C = r"""
#include <grp.h>
#include <stddef.h>
int setgroups(size_t n, const gid_t *l) { (void)n; (void)l; return 0; }
"""

# ---------------------------------------------------------------------------
# Seed specs. size: bytes; mkntfs: extra mkntfs args; tree: list of entries
#   ("dir", path) | ("file", path, nbytes, kind) | ("link", target, path)
#   ("symlink", target, path) | ("sparse", path, nbytes) | ("stream", path, stream, nbytes)
# kind: "rand" (seeded random), "text", "zero"
# ---------------------------------------------------------------------------
def _many(n, d="many"):
    return [("dir", d)] + [("file", f"{d}/f{i:03d}.txt", 16 + i, "text") for i in range(n)]


SPECS = [
    dict(id="S01_minimal", size=int(1.25 * MIB), mkntfs=["-L", "U1MIN"], tree=[],
         note="smallest size mkntfs accepts here (1280 KiB); no user content"),
    dict(id="S02_multi", size=2 * MIB, mkntfs=["-L", "U1MULTI"], seed=2, tree=[
        ("dir", "docs"), ("dir", "docs/sub"), ("dir", "media"),
        ("file", "readme.txt", 120, "text"), ("file", "docs/a.txt", 700, "text"),
        ("file", "docs/sub/b.bin", 3000, "rand"), ("file", "media/c.bin", 9000, "rand"),
        ("file", "empty.dat", 0, "zero"), ("file", "docs/zeros.bin", 4096, "zero")],
         note="files + nested directories; resident and non-resident $DATA"),
    dict(id="S03_index_alloc", size=2 * MIB, mkntfs=["-L", "U1INDX"], seed=3, tree=_many(80),
         note="80 entries in one directory -> non-resident $INDEX_ALLOCATION (INDX records)"),
    dict(id="S04_cluster512", size=int(1.5 * MIB), mkntfs=["-c", "512", "-L", "C512"], seed=4,
         tree=[("dir", "d"), ("file", "d/x.bin", 5000, "rand")],
         note="cluster = sector = 512 bytes (MFT record spans 2 clusters)"),
    dict(id="S05_cluster2048", size=2 * MIB, mkntfs=["-c", "2048", "-L", "C2048"], seed=5,
         tree=[("file", "y.bin", 5000, "rand")], note="2048-byte clusters"),
    dict(id="S06_sector4096", size=2 * MIB, mkntfs=["-s", "4096", "-c", "4096", "-L", "S4K"], seed=6,
         tree=[("file", "z.bin", 3000, "rand")],
         note="4096-byte sectors (1 fixup per 4 KiB; MFT record 4096 B)"),
    dict(id="S07_label_max", size=int(1.25 * MIB),
         mkntfs=["-L", "LabelÅÄÖ-ëñ-" + "X" * 20], tree=[],
         note="non-ASCII, 32-character volume label ($VOLUME_NAME)"),
    dict(id="S08_compress_noindex", size=2 * MIB, mkntfs=["-C", "-I", "-L", "CMPNOIDX"], seed=8,
         tree=[("file", "c.txt", 2000, "text")],
         note="-C (compression allowed) and -I (no content indexing) volume flags"),
    dict(id="S09_names", size=2 * MIB, mkntfs=["-L", "NAMES"], seed=9, tree=[
        ("file", "N" * 255, 10, "text"),
        ("file", "ünïcødé-文件-ファイル.txt", 10, "text"),
        ("file", "sp ace & semi;colon 'q'.txt", 10, "text"),
        ("dir", "l1"), ("dir", "l1/l2"), ("dir", "l1/l2/l3"), ("dir", "l1/l2/l3/l4"),
        ("dir", "l1/l2/l3/l4/l5"), ("dir", "l1/l2/l3/l4/l5/l6"),
        ("file", "l1/l2/l3/l4/l5/l6/deep.txt", 10, "text")],
         note="255-char name, Unicode names, shell-special characters, 6-level nesting"),
    dict(id="S10_links_streams", size=2 * MIB, mkntfs=["-L", "LINKS"], seed=10, tree=[
        ("file", "orig.txt", 300, "text"), ("link", "orig.txt", "hardlink.txt"),
        ("symlink", "orig.txt", "symlink.txt"), ("sparse", "sparse.bin", 960 * 1024),
        ("stream", "orig.txt", "ads1", 200), ("file", "big.bin", 40000, "rand")],
         note="hard link, symlink, sparse file sized to a 64 KiB multiple, named stream (ADS), larger file"),
    dict(id="S12_sparse_unaligned", size=2 * MIB, mkntfs=["-L", "SPARSE"], seed=12, tree=[
        ("sparse", "sparse.bin", 900 * 1024)], expected_rc=5,
         note="BOUNDARY, rejected by the target: ntfs-3g sparse file whose allocated size (900 KiB) "
              "is not a multiple of the 64 KiB compression frame; chkufsd reports an error (U1)"),
    dict(id="S11_mftzone", size=2 * MIB, mkntfs=["-z", "4", "-L", "MFTZ4"], seed=11,
         tree=[("file", "m.txt", 50, "text")], note="MFT zone multiplier 4"),
]


def run(cmd, **kw):
    return subprocess.run(cmd, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True, **kw)


def content(kind, n, rng):
    if kind == "zero":
        return bytes(n)
    if kind == "text":
        line = b"chkufsd seed text line 0123456789 abcdefghijklmnopqrstuvwxyz\n"
        return (line * (n // len(line) + 1))[:n]
    return bytes(rng.randrange(256) for _ in range(n))


POPULATE = r"""
import os, subprocess, sys, time, json
img, mp, shim, spec_path = sys.argv[1:5]
spec = json.load(open(spec_path))
env = dict(os.environ, LD_PRELOAD=shim + ":" + spec["libfaketime"], FAKETIME=spec["fixed_time"],
           FAKETIME_DONT_RESET="1")
opts = "no_def_opts,no_detach" + (",streams_interface=windows" if spec["streams"] else "")
p = subprocess.Popen(["ntfs-3g", "-o", opts, img, mp], env=env)
for _ in range(200):
    if os.path.ismount(mp): break
    time.sleep(0.05)
else:
    p.kill(); sys.exit("mount did not appear")
try:
    for e in spec["ops"]:
        k = e[0]
        if k == "dir": os.mkdir(os.path.join(mp, e[1]))
        elif k == "file": open(os.path.join(mp, e[1]), "wb").write(bytes.fromhex(e[2]))
        elif k == "link": os.link(os.path.join(mp, e[1]), os.path.join(mp, e[2]))
        elif k == "symlink": os.symlink(e[1], os.path.join(mp, e[2]))
        elif k == "sparse":
            with open(os.path.join(mp, e[1]), "wb") as f: f.truncate(e[2])
        elif k == "stream": open(os.path.join(mp, e[1]) + ":" + e[2], "wb").write(bytes.fromhex(e[3]))
finally:
    subprocess.run(["umount", mp])
    p.wait(timeout=60)
print("POPULATED")
"""


def build(spec, out_dir, work, shim):
    img = os.path.join(out_dir, spec["id"] + ".img")
    with open(img, "wb") as f:
        f.truncate(spec["size"])
    mk = ["mkntfs", "-F", "-q", "-T"] + spec["mkntfs"] + [img]
    env = dict(os.environ, LD_PRELOAD=LIBFAKETIME, FAKETIME=FIXED_TIME)
    r = run(mk, env=env)
    if r.returncode:
        raise RuntimeError(f"{spec['id']}: mkntfs failed: {r.stdout}")
    rng = random.Random(spec.get("seed", 0))
    ops, summary = [], []
    for e in spec["tree"]:
        if e[0] == "file":
            data = content(e[3], e[2], rng)
            ops.append(("file", e[1], data.hex())); summary.append(f"file {e[1][:40]} {e[2]}B {e[3]}")
        elif e[0] == "stream":
            data = content("rand", e[3], rng)
            ops.append(("stream", e[1], e[2], data.hex())); summary.append(f"stream {e[1]}:{e[2]} {e[3]}B")
        else:
            ops.append(e); summary.append(" ".join(str(x)[:40] for x in e))
    if ops:
        sp = os.path.join(work, spec["id"] + ".json")
        json.dump({"ops": ops, "libfaketime": LIBFAKETIME, "fixed_time": FIXED_TIME,
                   "streams": any(o[0] == "stream" for o in ops)}, open(sp, "w"))
        pyf = os.path.join(work, "populate.py")
        open(pyf, "w").write(POPULATE)
        mp = os.path.join(work, "mp_" + spec["id"])
        os.makedirs(mp, exist_ok=True)
        r = run(["unshare", "-U", "-m", "--map-root-user", sys.executable, pyf, img, mp, shim, sp])
        if "POPULATED" not in r.stdout:
            raise RuntimeError(f"{spec['id']}: populate failed: {r.stdout[-800:]}")
        os.rmdir(mp)
    data = open(img, "rb").read()
    meta = metadata(data)
    return {"id": spec["id"], "file": os.path.basename(img), "size": len(data),
            "sha256": hashlib.sha256(data).hexdigest(), "note": spec.get("note", ""),
            "mkntfs_cmd": "LD_PRELOAD=libfaketime FAKETIME='%s' %s" % (FIXED_TIME, " ".join(mk[:-1] + ["<img>"])),
            "content_seed": spec.get("seed", 0), "content": summary, "metadata": meta,
            "expected_target_rc": spec.get("expected_rc", 1)}


def metadata(img):
    v = ntfs_layout.Volume(img)
    b = v.boot
    m = {"bytes_per_sector": b.bytes_per_sector, "cluster": b.cluster, "total_sectors": b.total_sectors,
         "mft_lcn": b.mft_lcn, "mftmirr_lcn": b.mftmirr_lcn, "mft_record_size": b.mft_record_size,
         "index_record_size": b.index_record_size, "serial": f"{b.serial:#x}",
         "mft_runs": v.mft_runs}
    # how many records are in use, and which attribute kinds appear
    in_use, kinds, nr_index, reparse, named_data = 0, set(), 0, 0, 0
    n = 0
    while True:
        try:
            o, raw = v.raw_record(n)
        except ValueError:
            break
        if raw[:4] != b"FILE":
            n += 1
            if n > 4096:
                break
            continue
        try:
            r = ntfs_layout.parse_record(ntfs_layout.fixup_strip(raw))
        except ValueError:
            n += 1
            continue
        if r["flags"] & 1:
            in_use += 1
            for a in r["attrs"]:
                kinds.add(ntfs_layout.ATTR_NAMES.get(a.type, hex(a.type)))
                if a.type == 0xA0 and n >= 16:
                    nr_index += 1
                if a.type == 0xC0:
                    reparse += 1
                if a.type == 0x80 and a.name:
                    named_data += 1
        n += 1
        if (n * b.mft_record_size) >= sum(ln for _, _, ln in v.mft_runs) * b.cluster:
            break
    m.update({"mft_records_scanned": n, "records_in_use": in_use, "attribute_types": sorted(kinds),
              "user_dirs_with_index_allocation": nr_index, "reparse_points": reparse,
              "named_data_streams": named_data})
    return m


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("out_dir")
    ap.add_argument("--only", default="")
    ap.add_argument("--work", default=None)
    a = ap.parse_args()
    os.makedirs(a.out_dir, exist_ok=True)
    work = a.work or os.path.join(a.out_dir, ".work")
    os.makedirs(work, exist_ok=True)
    shim = os.path.join(work, "setgroups_shim.so")
    src = os.path.join(work, "setgroups_shim.c")
    open(src, "w").write(SHIM_C)
    r = run(["gcc", "-shared", "-fPIC", "-O2", "-o", shim, src])
    if r.returncode:
        sys.exit("shim build failed: " + r.stdout)
    only = set(x for x in a.only.split(",") if x)
    results = []
    for spec in SPECS:
        if only and spec["id"] not in only and spec["id"].split("_")[0] not in only:
            continue
        t = time.time()
        res = build(spec, a.out_dir, work, shim)
        res["build_seconds"] = round(time.time() - t, 2)
        results.append(res)
        print(f"{res['id']:22s} {res['size']:8d} B  sha256={res['sha256'][:16]}  "
              f"records_in_use={res['metadata']['records_in_use']}  "
              f"attrs={len(res['metadata']['attribute_types'])}")
    manifest = {"generator": "ntfs_seedgen.py", "fixed_time": FIXED_TIME,
                "tools": tool_versions(), "seeds": results}
    json.dump(manifest, open(os.path.join(a.out_dir, "manifest.json"), "w"), indent=1)
    shutil.rmtree(work, ignore_errors=True)


def tool_versions():
    q = run(["dpkg-query", "-W", "-f=${Package} ${Version}\n", "ntfs-3g", "libfaketime", "util-linux"])
    return q.stdout.strip().splitlines()


if __name__ == "__main__":
    main()

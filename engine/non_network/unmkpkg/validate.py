#!/usr/bin/env python3
"""
validate.py -- Standalone target-validation for the unmkpkg package tooling (P3,
Step 4). Generates packages with pkggen, validates each independently (checksum
+ structure), then runs the REAL ARM32 `unmkpkg -u` under QEMU to confirm
extraction, each in its own fresh temporary directory.

It also drives the actual compiled AFL++ mutator (via ./mutator_cli) to produce
structure-preserving mutations and runs those through the target too, and
exercises a deliberately corrupted-checksum package to observe the target's
checksum enforcement.

For every case it records: package size, entry count, filename lengths, expected
checksum, stored checksum, checksum validity, structural validity, extraction
result. Checksum validity, structural validity and extraction success are kept
distinct.

Exit code is nonzero only on an internal inconsistency (our own "valid" package
failing its checksum/structure invariants, or the two independent checksum
implementations disagreeing). The ARM target's observed behaviour -- including
whether it enforces the checksum on unpack -- is reported descriptively, since
that is a property of the binary under test, not of this tooling.
"""

from __future__ import annotations

import os
import shutil
import subprocess
import sys
import tempfile

import checksum
import checksum_ref
import pkggen

ROOTFS = os.path.expanduser("~/fuzzwork/rootfs")
UNMKPKG = os.path.join(ROOTFS, "bin", "unmkpkg")
QEMU = "qemu-arm"
HERE = os.path.dirname(os.path.abspath(__file__))
MUTATOR_CLI = os.path.join(HERE, "mutator_cli")

_inconsistencies = 0


def rmtree_force(path: str) -> None:
    """Remove a tree even when the target left files with awkward permissions
    (QEMU-extracted files can have unusual modes); chmod and retry on error."""
    def onerr(func, p, _exc):
        try:
            os.chmod(p, 0o700)
            func(p)
        except OSError:
            pass
    shutil.rmtree(path, onerror=onerr)


def note_inconsistency(msg: str) -> None:
    global _inconsistencies
    _inconsistencies += 1
    print(f"    !! INTERNAL INCONSISTENCY: {msg}")


def is_safe_relname(name: bytes) -> bool:
    """A safe relative path to extract within a sandbox dir."""
    if not name or b"\x00" in name:
        return False
    if name.startswith(b"/"):
        return False
    try:
        s = name.decode("utf-8")
    except UnicodeDecodeError:
        return False
    # Reject empty components, '.', and '..' anywhere in the path.
    for p in s.replace("\\", "/").split("/"):
        if p in ("", "..", "."):
            return False
    return True


def run_unpack(pkg_bytes: bytes):
    """Write the package to a fresh temp dir and run `unmkpkg -u` there.
    Returns (rc, stdout+stderr, {relpath: content}) with extraction sandboxed."""
    workdir = tempfile.mkdtemp(prefix="unmkpkg_val_")
    try:
        pkg_path = os.path.join(workdir, "pkg.bin")
        out_dir = os.path.join(workdir, "out")
        os.makedirs(out_dir, exist_ok=True)
        with open(pkg_path, "wb") as fh:
            fh.write(pkg_bytes)
        try:
            # Run with cwd=workdir and RELATIVE paths: the target mirrors the
            # output directory tree relative to its cwd as a side effect, so a
            # relative out dir keeps that mirror inside the sandbox (cleaned up
            # below) instead of littering the caller's directory.
            proc = subprocess.run(
                [QEMU, "-L", ROOTFS, UNMKPKG, "-u", "pkg.bin", "out"],
                cwd=workdir, capture_output=True, timeout=30,
            )
            rc = proc.returncode
            out = (proc.stdout + proc.stderr).decode("utf-8", "replace")
        except subprocess.TimeoutExpired:
            return (None, "<timeout>", {})
        extracted = {}
        for root, _dirs, files in os.walk(out_dir):
            for fn in files:
                full = os.path.join(root, fn)
                rel = os.path.relpath(full, out_dir)
                with open(full, "rb") as fh:
                    extracted[rel] = fh.read()
        return (rc, out, extracted)
    finally:
        rmtree_force(workdir)


def checks_for(blob: bytes):
    """Independent checksum + structure checks on a package we built/obtained."""
    body = blob[:-4]
    stored = blob[-4:]
    exp_primary = checksum.checksum_bytes(body)
    exp_ref = checksum_ref.checksum_bytes(body)
    if exp_primary != exp_ref:
        note_inconsistency("primary vs reference checksum disagree")
    parsed = pkggen.parse_package(blob)
    return {
        "expected": exp_primary,
        "stored": stored,
        "checksum_ok": stored == exp_primary,
        "ref_agrees": exp_primary == exp_ref,
        "structural_ok": parsed.structural_ok,
        "entries": parsed.entries,
        "note": parsed.note,
    }


def report_case(title: str, blob: bytes, expect_extract: bool = True,
                corrupted: bool = False) -> None:
    print(f"\n[{title}]")
    c = checks_for(blob)
    name_lens = [e.namelen for e in c["entries"]]
    print(f"    package size      : {len(blob)} bytes")
    print(f"    entry count       : {len(c['entries'])}")
    print(f"    filename lengths  : {name_lens}")
    print(f"    expected checksum : {c['expected'].hex()}")
    print(f"    stored checksum   : {c['stored'].hex()}")
    print(f"    checksum valid    : {c['checksum_ok']}  (ref agrees: {c['ref_agrees']})")
    print(f"    structural valid  : {c['structural_ok']}  {('['+c['note']+']') if c['note'] else ''}")

    # Internal invariant: a package we declared valid must be self-consistent.
    if not corrupted:
        if not c["checksum_ok"]:
            note_inconsistency(f"{title}: our valid package has a bad checksum")
        if not c["structural_ok"]:
            note_inconsistency(f"{title}: our valid package is structurally invalid")

    # Extraction (sandboxed). Skip if any name is not a safe relative path.
    unsafe = [e for e in c["entries"] if not is_safe_relname(e.name)]
    if unsafe:
        print("    extraction result : SKIPPED (entry name not a safe relative "
              "path; not extracted to avoid escaping the sandbox)")
        return
    rc, out, extracted = run_unpack(blob)
    ok_markers = (rc == 0) and ("success" in out.lower())
    print(f"    extraction result : rc={rc}  success_marker={ok_markers}  "
          f"files_extracted={len(extracted)}")
    first_line = out.strip().splitlines()[-1] if out.strip() else ""
    print(f"    target said       : {first_line!r}")

    if not corrupted and expect_extract:
        # Confirm extracted contents match the package entries (flat names only).
        match = True
        for e in c["entries"]:
            rel = e.name.decode("utf-8", "replace")
            if rel not in extracted or extracted[rel] != e.content:
                match = False
                break
        print(f"    content match     : {match}")
        if ok_markers and not match:
            note_inconsistency(f"{title}: extracted content mismatch")


def main() -> int:
    print("== unmkpkg target validation (QEMU) ==")
    print(f"   target : {UNMKPKG}")
    print(f"   rootfs : {ROOTFS}")
    if not os.path.exists(UNMKPKG):
        print("   ERROR: target binary not found", file=sys.stderr)
        return 2

    # Case 1: minimal valid package.
    report_case("1. minimal valid package",
                pkggen.build_package([("a.txt", b"hello\n")]))

    # Case 2: multiple-entry package (flat, safe names).
    report_case("2. multiple-entry package", pkggen.build_package([
        ("alpha", b"first\n"),
        ("beta.cfg", b"key=value\n"),
        ("gamma.bin", bytes(range(16))),
    ]))

    # Case 3 & 4: different body lengths exercising all partial-chunk residues.
    #   body length mod 4 == 0,1,2,3 by varying content length.
    for res, content in [(0, b"ab"), (1, b"abc"), (2, b"abcd"), (3, b"a")]:
        blob = pkggen.build_package([("f", content)])
        body_mod = (len(blob) - 4) % 4
        report_case(f"3/4. body-length mod4={body_mod} (content {len(content)}B)",
                    blob)

    # Case 6: independently verified checksum values (reported inline above via
    # 'ref agrees'); summarise here across a batch of random valid packages.
    print("\n[6. independent checksum verification over 50 random packages]")
    import random
    rng = random.Random(2026)
    agree = 0
    for _ in range(50):
        n = rng.randint(1, 16)
        entries = []
        for i in range(n):
            nm = "n%d_%s" % (i, "x" * rng.randint(0, 6))
            ct = bytes(rng.randrange(256) for _ in range(rng.randint(0, 40)))
            entries.append((nm, ct))
        blob = pkggen.build_package(entries)
        body = blob[:-4]
        if (checksum.checksum_bytes(body) == checksum_ref.checksum_bytes(body)
                == blob[-4:]):
            agree += 1
        else:
            note_inconsistency("random package checksum disagreement")
    print(f"    primary == reference == stored : {agree}/50")

    # Case 5: multiple structure-preserving mutations from the REAL mutator.
    print("\n[5. real-mutator structure-preserving mutations -> target]")
    if not os.path.exists(MUTATOR_CLI):
        print("    SKIPPED: ./mutator_cli not built (run `make mutator_cli`)")
    else:
        seed = pkggen.build_package([
            ("one", b"alpha"), ("two", b"beta"), ("three", b"gamma"),
        ])
        mdir = tempfile.mkdtemp(prefix="unmkpkg_mut_")
        try:
            seed_path = os.path.join(mdir, "seed.pkg")
            with open(seed_path, "wb") as fh:
                fh.write(seed)
            out_mut = os.path.join(mdir, "muts")
            os.makedirs(out_mut, exist_ok=True)
            # Single-step mutations from the clean seed across many AFL seeds, so
            # each output is one structure-aware edit of a valid package.
            blobs = []
            for s in range(1, 25):
                r = subprocess.run(
                    [MUTATOR_CLI, seed_path, out_mut, "1", str(s), "4096"],
                    capture_output=True, timeout=30)
                p = os.path.join(out_mut, "mut_000.pkg")
                if r.returncode == 0 and os.path.exists(p):
                    with open(p, "rb") as fh:
                        blobs.append(fh.read())
            print(f"    collected {len(blobs)} single-step mutations")
            valid_ck = valid_struct = extracted_ok = skipped = 0
            for blob in blobs:
                c = checks_for(blob)
                if c["checksum_ok"]:
                    valid_ck += 1
                if c["structural_ok"]:
                    valid_struct += 1
                if any(not is_safe_relname(e.name) for e in c["entries"]):
                    skipped += 1
                    continue
                rc, out, extracted = run_unpack(blob)
                if rc == 0 and "success" in out.lower():
                    extracted_ok += 1
            n = len(blobs)
            print(f"    checksum valid    : {valid_ck}/{n}")
            print(f"    structural valid  : {valid_struct}/{n}")
            print(f"    extracted OK      : {extracted_ok}/{n} "
                  f"(skipped {skipped} with non-safe names)")
            if valid_ck != n or valid_struct != n:
                note_inconsistency("mutator produced a structurally/checksum "
                                   "invalid package on the normal path")
        finally:
            rmtree_force(mdir)

    # Case 7: deliberately corrupted checksum (observe target enforcement).
    good = pkggen.build_package([("a.txt", b"hello\n")])
    bad = bytearray(good)
    bad[-1] ^= 0xFF
    report_case("7. deliberately corrupted checksum", bytes(bad),
                expect_extract=False, corrupted=True)
    print("    (above shows how the ARM target responds to a bad checksum.)")

    print(f"\n== validation done; internal inconsistencies: {_inconsistencies} ==")
    return 1 if _inconsistencies else 0


if __name__ == "__main__":
    raise SystemExit(main())

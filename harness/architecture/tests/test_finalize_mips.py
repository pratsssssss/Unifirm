"""End-to-end test of the result stage's non-network path on MIPS (triage/reporting/finalize.py): crash replay under the
architecture's QEMU, faulting PC, symbol, CWE, finding folder, and that the generated repro.sh reproduces.

This is a PIPELINE test with a synthetic target, not a finding: a freestanding MIPS32R2 program that segfaults in
crash_here() when stdin starts with 'C' is placed where the jsonfilter adapter's binary would be, in a synthetic run
folder (work/0_unpack/rootfs, arch.env, 8_nonnet/jsonfilter/crashes). Little and big endian are both tested.
Skipped when mipsel-linux-gnu-gcc or the QEMU user binaries are not installed.
"""
from __future__ import annotations
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import unittest

ARCH = Path(__file__).resolve().parents[1]
REPO = ARCH.parents[1]
GCC = shutil.which("mipsel-linux-gnu-gcc")
SRC = r'''
static long sys_read(void *b, unsigned long n) {
  register long v0 __asm__("$2") = 4003; register long a0 __asm__("$4") = 0;
  register void *a1 __asm__("$5") = b; register unsigned long a2 __asm__("$6") = n;
  __asm__ volatile("syscall" : "+r"(v0) : "r"(a0), "r"(a1), "r"(a2) : "memory"); return v0; }
static void sys_exit(long s) {
  register long v0 __asm__("$2") = 4001; register long a0 __asm__("$4") = s;
  __asm__ volatile("syscall" : "+r"(v0) : "r"(a0) : "$5", "$6", "$7", "memory"); __builtin_unreachable(); }
__attribute__((noinline)) void crash_here(const char *p) { volatile int *volatile q = 0; *q = p[1]; }
void _start(void) { char in[16] = {0}; sys_read(in, sizeof in); if (in[0] == 'C') crash_here(in); sys_exit(0); }
'''


@unittest.skipUnless(GCC and shutil.which("qemu-mipsel-static") and shutil.which("qemu-mips-static"),
                     "needs mipsel-linux-gnu-gcc, qemu-mipsel-static, qemu-mips-static")
class FinalizeMipsTests(unittest.TestCase):
    def run_case(self, endian: str, fam: str, qemu: str) -> None:
        with tempfile.TemporaryDirectory() as t:
            out = Path(t) / "out"
            work = out / "work"
            rootfs = work / "0_unpack/rootfs"
            (rootfs / "usr/bin").mkdir(parents=True)
            src = Path(t) / "t.c"
            src.write_text(SRC)
            tgt = rootfs / "usr/bin/jsonfilter"
            subprocess.run([GCC, f"-E{endian}", "-march=mips32r2", "-mabi=32", "-O1", "-nostdlib", "-static",
                            "-ffreestanding", "-fno-pic", "-mno-abicalls", "-Wl,-e,_start", "-o", str(tgt), str(src)],
                           check=True, capture_output=True)
            (work / "0_unpack/arch.env").write_text(f"ARCH_FAMILY={fam}\nQEMU_USER=/usr/bin/{qemu}\n")
            camp = work / "8_nonnet/jsonfilter"
            (camp / "crashes").mkdir(parents=True)
            (camp / "seeds").mkdir()
            (camp / "seeds/s").write_bytes(b"{}\n")
            (camp / "crashes/id:000000,sig:11,src:000000,time:1500,execs:9").write_bytes(b"C" + b"z" * 7)
            (camp / "target.txt").write_text("usr/bin/jsonfilter\n")
            (camp / "reach.txt").write_text("note\nfiles in the image that reference 'jsonfilter' (first 50):\n"
                                            "  /lib/functions/network.sh\n")
            (out / "metrics").mkdir()
            env = {**os.environ, "FINALIZE_SECS": "20"}
            p = subprocess.run([sys.executable, "-I", str(REPO / "triage/reporting/finalize.py"), "--out", str(out),
                                "--fw", "synthetic.bin", "--secs", "1", "--code", str(REPO)],
                               capture_output=True, text=True, env=env, timeout=300)
            self.assertEqual(p.returncode, 0, p.stdout + p.stderr)
            self.assertIn("1 non-network", p.stdout)
            fdirs = sorted((out / "findings").iterdir())
            self.assertEqual(len(fdirs), 1)
            txt = (fdirs[0] / "finding.txt").read_text()
            self.assertIn("CWE-119", txt)
            self.assertIn("crash_here+0x", txt)
            self.assertIn("jsonfilter (OpenWrt JSON path tool)", txt)
            self.assertIn("/lib/functions/network.sh", txt)                 # reachability from reach.txt
            self.assertIn("not network-facing", txt)
            repro = (fdirs[0] / "repro.sh").read_text()
            self.assertIn(qemu, repro)
            self.assertIn("< in", repro)                                     # stdin adapter
            self.assertNotIn("qemu-arm", repro)
            r = subprocess.run(["bash", str(fdirs[0] / "repro.sh")], capture_output=True, text=True,
                               env={**os.environ, "IN_IMAGE": "1"}, timeout=60)
            self.assertIn("REPRODUCED (signal 11)", r.stdout, r.stdout + r.stderr)
            row = (out / "findings.csv").read_text().splitlines()[1]
            self.assertIn(",jsonfilter,CWE-119,", row)

    def test_mips32le_crash_becomes_a_reproducible_finding(self):
        self.run_case("L", "mips32le", "qemu-mipsel-static")

    def test_mips32be_crash_becomes_a_reproducible_finding(self):
        self.run_case("B", "mips32be", "qemu-mips-static")


if __name__ == "__main__":
    unittest.main()

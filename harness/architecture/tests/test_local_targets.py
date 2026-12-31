"""Tests of the MIPS local-input adapters fwtool and busybox_tar (harness/architecture/targets.py):

- registry: discovery on validated / unvalidated profiles, other families, missing binaries; adapter spec
- corpora: committed seeds equal the generator's output (corpora/make_corpora.py); valid-/malformed- naming; the fwtool
  seeds are well-formed or malformed as named (format re-implemented here); no seed is the known crashing input
- finalize.py: a crash of a file-input adapter (fwtool, @@) and of a stdin adapter on a multi-call binary (busybox_tar)
  becomes a finding whose repro.sh uses the adapter's own arguments, on MIPS32 LE and BE (synthetic targets)
- optional, real firmware (SAPTANG_TEST_ROOTFS=<rootfs>[:<rootfs>...], extracted OpenWrt MIPS root file systems):
  valid seeds accepted, malformed seeds rejected without a crash, and the fwtool trailer-size crash
  (tests/data/fwtool-trailer-size.poc, see docs/MIPS_LOCAL_TARGETS.md) still reproduces with a clean control

    PYTHONDONTWRITEBYTECODE=1 python3 -m unittest discover -s harness/architecture/tests -p 'test_*.py' -v
"""
from __future__ import annotations
import os
from pathlib import Path
import shutil
import struct
import subprocess
import sys
import tempfile
import unittest
import zlib
from unittest.mock import patch

ARCH = Path(__file__).resolve().parents[1]
REPO = ARCH.parents[1]
CORPORA = ARCH / "corpora"
DATA = Path(__file__).resolve().parent / "data"
sys.path.insert(0, str(ARCH))
import targets  # noqa: E402

PROFILES = {"mips32le": "mips32le-r2-o32-mips16-soft-dynamic", "mips32be": "mips32be-r2-o32-mips16-soft-dynamic"}
NEW = ("fwtool", "busybox_tar")


def ok_profile(fam: str) -> dict:
    return {"id": PROFILES[fam], "resolution_status": "execution-supported"}


class LocalTargetRegistryTests(unittest.TestCase):
    def layout(self, root: Path, files: tuple[str, ...]) -> None:
        for rel in files:
            (root / rel).parent.mkdir(parents=True, exist_ok=True)
            (root / rel).write_bytes(b"ELF fixture")

    def test_discovered_on_both_mips_families_with_validated_profile(self):
        for fam in PROFILES:
            with tempfile.TemporaryDirectory() as t:
                root = Path(t)
                self.layout(root, ("usr/bin/fwtool", "bin/busybox", "usr/bin/jsonfilter"))
                with patch.object(targets, "resolve_target", return_value=(None, ok_profile(fam))):
                    chosen, skipped = targets.discover(root, {"family": fam})
                self.assertEqual([(c["adapter"], c["path"]) for c in chosen],
                                 [("jsonfilter", "usr/bin/jsonfilter"), ("fwtool", "usr/bin/fwtool"),
                                  ("busybox_tar", "bin/busybox")])
                self.assertEqual(skipped, [])

    def test_alternative_paths(self):
        with tempfile.TemporaryDirectory() as t:
            root = Path(t)
            self.layout(root, ("sbin/fwtool", "usr/bin/busybox"))
            with patch.object(targets, "resolve_target", return_value=(None, ok_profile("mips32le"))):
                chosen, _ = targets.discover(root, {"family": "mips32le"})
            self.assertEqual([(c["adapter"], c["path"]) for c in chosen],
                             [("fwtool", "sbin/fwtool"), ("busybox_tar", "usr/bin/busybox")])

    def test_missing_binaries_are_skipped_silently(self):
        with tempfile.TemporaryDirectory() as t:
            chosen, skipped = targets.discover(Path(t), {"family": "mips32be"})
            self.assertEqual((chosen, skipped), ([], []))

    def test_unvalidated_or_unresolved_profile_is_reported(self):
        cases = ({"id": "mips32le-recognized", "resolution_status": "recognized-not-executable",
                  "resolution_reason": "dynamic linkage, PIE, ABI, ISA, floating-point, or linking tuple has no "
                                       "validated capability"},
                 {"id": PROFILES["mips32le"], "resolution_status": "recognized-not-executable",
                  "resolution_reason": "runtime validation failed: missing libc"})
        for prof in cases:
            with tempfile.TemporaryDirectory() as t:
                root = Path(t)
                self.layout(root, ("usr/bin/fwtool", "bin/busybox"))
                with patch.object(targets, "resolve_target", return_value=(None, prof)):
                    chosen, skipped = targets.discover(root, {"family": "mips32le"})
                self.assertEqual(chosen, [])
                self.assertEqual([s["adapter"] for s in skipped], list(NEW))
                for s in skipped:
                    self.assertTrue("not one this adapter was validated for" in s["reason"]
                                    or s["reason"] == prof["resolution_reason"], s)

    def test_not_used_on_arm_images_with_reason(self):
        with tempfile.TemporaryDirectory() as t:
            root = Path(t)
            self.layout(root, ("usr/bin/fwtool", "bin/busybox", "bin/unmkpkg"))
            chosen, skipped = targets.discover(root, {"family": "arm32le", "profile": "arm32le"})
            self.assertEqual([c["adapter"] for c in chosen], ["unmkpkg"])
            self.assertEqual({s["adapter"]: s["reason"] for s in skipped},
                             {a: f"adapter {a} supports mips32le, mips32be; this image is arm32le" for a in NEW})

    def spec_env(self, adapter: str) -> dict[str, str]:
        out = subprocess.run([sys.executable, "-I", str(ARCH / "targets.py"), "spec", adapter],
                             capture_output=True, text=True)
        self.assertEqual(out.returncode, 0, out.stderr)
        keys = ("INPUT_MODE", "TARGET_ARGS", "CORPUS", "DICT", "SELFCHECK_RC", "REACH_PATTERN", "TIMEOUT_MS")
        env = subprocess.run(["bash", "-c", out.stdout + "printf '%s\\x1f' " + " ".join(f'"${k}"' for k in keys)],
                             capture_output=True, text=True).stdout.split("\x1f")
        return dict(zip(keys, env))

    def test_spec_fwtool(self):
        e = self.spec_env("fwtool")
        self.assertEqual((e["INPUT_MODE"], e["TARGET_ARGS"], e["SELFCHECK_RC"], e["REACH_PATTERN"]),
                         ("file", "-q -i /dev/null @@", "0", ""))
        self.assertTrue(Path(e["CORPUS"]).is_dir() and Path(e["DICT"]).is_file())

    def test_spec_busybox_tar(self):
        e = self.spec_env("busybox_tar")
        self.assertEqual((e["INPUT_MODE"], e["TARGET_ARGS"], e["SELFCHECK_RC"]), ("stdin", "tar -tz", "0"))
        self.assertTrue(Path(e["CORPUS"]).is_dir() and Path(e["DICT"]).is_file())
        self.assertIn("/bin/tar", e["REACH_PATTERN"])

    def test_jsonfilter_spec_has_no_selfcheck(self):
        e = self.spec_env("jsonfilter")
        self.assertEqual((e["SELFCHECK_RC"], e["REACH_PATTERN"]), ("", ""))

    def test_reach_texts_separate_campaign_and_device_invocation(self):
        fw, bt = targets.BY_ID["fwtool"]["reach"], targets.BY_ID["busybox_tar"]["reach"]
        self.assertIn("fwtool -q -i /dev/null", fw)
        self.assertIn("fwtool -q -i /tmp/sysupgrade.meta", fw)
        self.assertIn("busybox tar -tz", bt)
        self.assertIn("tar -tzf /tmp/backup.tar.gz", bt)
        for t in (fw, bt):
            self.assertIn("authenticated", t)


def fw_parse_last(data: bytes) -> tuple[bytes, int, int, int, bool]:
    """(magic, crc field, type, size, crc ok) of the last fwtool trailer, as fwtool's extract_data() reads it."""
    tr = data[-16:]
    magic, crc, typ, size = tr[:4], struct.unpack(">I", tr[4:8])[0], tr[8], struct.unpack(">I", tr[12:16])[0]
    return magic, crc, typ, size, crc == (zlib.crc32(data[:-16]) ^ 0xffffffff)


class CorpusTests(unittest.TestCase):
    def test_committed_corpora_equal_the_generator_output(self):
        with tempfile.TemporaryDirectory() as t:
            subprocess.run([sys.executable, "-I", str(CORPORA / "make_corpora.py"), t], check=True)
            for name in NEW:
                gen = {p.name: p.read_bytes() for p in (Path(t) / name).iterdir()}
                com = {p.name: p.read_bytes() for p in (CORPORA / name).iterdir()}
                self.assertEqual(sorted(gen), sorted(com), name)
                for fn in gen:
                    self.assertEqual(gen[fn], com[fn], f"{name}/{fn} differs from make_corpora.py output")

    def test_naming_and_mix(self):
        for name in NEW:
            files = [p.name for p in (CORPORA / name).iterdir()]
            self.assertTrue(all(f.startswith(("valid-", "malformed-")) for f in files), files)
            self.assertGreaterEqual(sum(f.startswith("valid-") for f in files), 3)
            self.assertGreaterEqual(sum(f.startswith("malformed-") for f in files), 3)
            self.assertTrue(all((CORPORA / name / f).stat().st_size < 64 * 1024 for f in files))

    def test_fwtool_valid_seeds_are_well_formed(self):
        for p in sorted((CORPORA / "fwtool").glob("valid-*")):
            magic, _crc, typ, size, crc_ok = fw_parse_last(p.read_bytes())
            self.assertEqual(magic, b"FWx0", p.name)
            self.assertTrue(crc_ok, p.name)
            self.assertIn(typ, (0, 1), p.name)
            self.assertTrue(16 < size <= 32768 + 16 and size < p.stat().st_size, p.name)

    def test_no_seed_is_the_known_crash(self):
        # the trailer-size defect needs a negative data_len: a CRC-valid trailer with size < 16 (docs/MIPS_LOCAL_TARGETS.md)
        for p in (CORPORA / "fwtool").iterdir():
            d = p.read_bytes()
            if len(d) >= 17 and d[-16:-12] == b"FWx0":
                _m, _c, _t, size, crc_ok = fw_parse_last(d)
                self.assertFalse(crc_ok and size < 16, p.name)

    def test_busybox_tar_seeds_are_gzip_except_the_plain_tar_one(self):
        for p in (CORPORA / "busybox_tar").iterdir():
            self.assertEqual(p.read_bytes()[:2] == b"\x1f\x8b", p.suffix == ".tgz", p.name)

    def test_poc_file_is_the_documented_17_byte_input(self):
        d = (DATA / "fwtool-trailer-size.poc").read_bytes()
        self.assertEqual(len(d), 17)
        magic, crc, typ, size, crc_ok = fw_parse_last(d)
        self.assertEqual((magic, crc, typ, size, crc_ok), (b"FWx0", 0x2dfd1072, 1, 0x0f, True))


GCC = shutil.which("mipsel-linux-gnu-gcc")
# freestanding MIPS32R2 targets that segfault in crash_here() when the input starts with 'C':
#   STDIN_SRC reads stdin (busybox_tar-like), FILE_SRC opens the file "in" (finalize.py replays file adapters in a
#   scratch folder with @@ replaced by "in", so fwtool's arguments become '-q -i /dev/null in')
COMMON = r'''
static long sc3(long n, long a, long b, long c) {
  register long v0 __asm__("$2") = n; register long a0 __asm__("$4") = a;
  register long a1 __asm__("$5") = b; register long a2 __asm__("$6") = c;
  __asm__ volatile("syscall" : "+r"(v0) : "r"(a0), "r"(a1), "r"(a2) : "$7", "memory"); return v0; }
__attribute__((noinline)) void crash_here(const char *p) { volatile int *volatile q = 0; *q = p[1]; }
'''
STDIN_SRC = COMMON + r'''
void _start(void) { char in[16] = {0}; sc3(4003, 0, (long)in, sizeof in); if (in[0] == 'C') crash_here(in);
  sc3(4001, 0, 0, 0); for (;;); }
'''
FILE_SRC = COMMON + r'''
void _start(void) { char in[16] = {0}; long fd = sc3(4005, (long)"in", 0, 0);
  if (fd >= 0) sc3(4003, fd, (long)in, sizeof in); if (in[0] == 'C') crash_here(in); sc3(4001, 0, 0, 0); for (;;); }
'''


@unittest.skipUnless(GCC and shutil.which("qemu-mipsel-static") and shutil.which("qemu-mips-static"),
                     "needs mipsel-linux-gnu-gcc, qemu-mipsel-static, qemu-mips-static")
class FinalizeLocalTargetTests(unittest.TestCase):
    def run_case(self, adapter: str, rel: str, src: str, endian: str, fam: str, qemu: str) -> tuple[str, str]:
        with tempfile.TemporaryDirectory() as t:
            out = Path(t) / "out"
            work = out / "work"
            rootfs = work / "0_unpack/rootfs"
            tgt = rootfs / rel
            tgt.parent.mkdir(parents=True)
            (Path(t) / "t.c").write_text(src)
            subprocess.run([GCC, f"-E{endian}", "-march=mips32r2", "-mabi=32", "-O1", "-nostdlib", "-static",
                            "-ffreestanding", "-fno-pic", "-mno-abicalls", "-Wl,-e,_start", "-o", str(tgt),
                            str(Path(t) / "t.c")], check=True, capture_output=True)
            (work / "0_unpack/arch.env").write_text(f"ARCH_FAMILY={fam}\nQEMU_USER=/usr/bin/{qemu}\n")
            camp = work / "8_nonnet" / adapter
            (camp / "crashes").mkdir(parents=True)
            (camp / "seeds").mkdir()
            (camp / "seeds/valid-s").write_bytes(b"ok")
            (camp / "crashes/id:000000,sig:11,src:000000,time:1500,execs:9").write_bytes(b"C" + b"z" * 7)
            (camp / "target.txt").write_text(rel + "\n")
            (camp / "reach.txt").write_text("note\nfiles in the image that match 'x' (first 50):\n  /sbin/sysupgrade\n")
            (out / "metrics").mkdir()
            p = subprocess.run([sys.executable, "-I", str(REPO / "triage/reporting/finalize.py"), "--out", str(out),
                                "--fw", "synthetic.bin", "--secs", "1", "--code", str(REPO)],
                               capture_output=True, text=True, env={**os.environ, "FINALIZE_SECS": "20"}, timeout=300)
            self.assertEqual(p.returncode, 0, p.stdout + p.stderr)
            fdirs = sorted((out / "findings").iterdir())
            self.assertEqual(len(fdirs), 1, p.stdout)
            txt = (fdirs[0] / "finding.txt").read_text()
            repro = (fdirs[0] / "repro.sh").read_text()
            self.assertIn(targets.BY_ID[adapter]["label"], txt)
            self.assertIn("crash_here+0x", txt)              # PC inside the target ELF: still symbolised on MIPS
            self.assertNotIn("outside", txt.split("affected:")[1].splitlines()[0])
            self.assertIn("/sbin/sysupgrade", txt)
            self.assertIn(qemu, repro)
            r = subprocess.run(["bash", str(fdirs[0] / "repro.sh")], capture_output=True, text=True,
                               env={**os.environ, "IN_IMAGE": "1"}, timeout=60)
            self.assertIn("REPRODUCED (signal 11)", r.stdout, r.stdout + r.stderr)
            row = (out / "findings.csv").read_text().splitlines()[1]
            self.assertIn(f",{adapter},", row)
            return txt, repro

    def check_fwtool(self, endian, fam, qemu):
        _txt, repro = self.run_case("fwtool", "usr/bin/fwtool", FILE_SRC, endian, fam, qemu)
        self.assertIn("-q -i /dev/null in", repro)
        self.assertNotIn("< in", repro)

    def check_tar(self, endian, fam, qemu):
        _txt, repro = self.run_case("busybox_tar", "bin/busybox", STDIN_SRC, endian, fam, qemu)
        self.assertIn("bin/busybox\" tar -tz < in", repro)

    def test_fwtool_file_adapter_le(self):
        self.check_fwtool("L", "mips32le", "qemu-mipsel-static")

    def test_fwtool_file_adapter_be(self):
        self.check_fwtool("B", "mips32be", "qemu-mips-static")

    def test_busybox_tar_stdin_adapter_le(self):
        self.check_tar("L", "mips32le", "qemu-mipsel-static")

    def test_busybox_tar_stdin_adapter_be(self):
        self.check_tar("B", "mips32be", "qemu-mips-static")


ROOTFS = [Path(p) for p in os.environ.get("SAPTANG_TEST_ROOTFS", "").split(":") if p]


@unittest.skipUnless(ROOTFS, "set SAPTANG_TEST_ROOTFS=<extracted OpenWrt MIPS rootfs>[:...] to run against real binaries")
class RealFirmwareTests(unittest.TestCase):
    def qemu(self, elf: Path) -> str:
        return {1: "qemu-mipsel-static", 2: "qemu-mips-static"}[elf.read_bytes()[5]]

    def run_target(self, root: Path, adapter: str, data: bytes) -> int:
        a = targets.BY_ID[adapter]
        rel = next(p for p in a["paths"] if (root / p).is_file())
        with tempfile.TemporaryDirectory() as t:
            (Path(t) / "in").write_bytes(data)
            args = [x.replace("@@", "in") for x in a["target_args"]]
            stdin = open(Path(t) / "in", "rb") if a["input_mode"] == "stdin" else subprocess.DEVNULL
            try:
                return subprocess.run([self.qemu(root / rel), "-L", str(root), str(root / rel), *args], cwd=t,
                                      stdin=stdin, capture_output=True, timeout=30).returncode
            finally:
                if stdin is not subprocess.DEVNULL:
                    stdin.close()

    def test_seeds_on_real_binaries(self):
        for root in ROOTFS:
            for adapter in NEW:
                if not any((root / p).is_file() for p in targets.BY_ID[adapter]["paths"]):
                    continue
                for p in sorted((CORPORA / adapter).iterdir()):
                    rc = self.run_target(root, adapter, p.read_bytes())
                    with self.subTest(root=str(root), seed=f"{adapter}/{p.name}"):
                        if p.name.startswith("valid-"):
                            self.assertEqual(rc, 0)
                        else:
                            self.assertNotIn(rc, (0, 124), "malformed seed accepted or hung")
                            self.assertFalse(rc < 0 or rc > 128, f"malformed seed crashed the target (rc {rc})")

    def test_fwtool_trailer_size_crash_regression(self):
        poc = (DATA / "fwtool-trailer-size.poc").read_bytes()
        control = poc[:-4] + struct.pack(">I", len(poc))            # same bytes, correct trailer size
        for root in ROOTFS:
            if not (root / "usr/bin/fwtool").is_file():
                continue
            with self.subTest(root=str(root)):
                self.assertEqual([self.run_target(root, "fwtool", poc) for _ in range(3)], [-11] * 3)
                self.assertNotIn(-11, [self.run_target(root, "fwtool", control) for _ in range(3)])


if __name__ == "__main__":
    unittest.main()

"""Unit tests of the multi-architecture integration into the submission pipeline:
firmware-format identification (formats.py), extraction entry point (extract.py), architecture / endianness / ABI /
MIPS16 detection and runtime selection (detect_arch.py), the stage-support table (stages.py), the adapter
registry (targets.py), and failure propagation (unsupported CPU, missing or mismatched runner, nothing to fuzz).

    PYTHONDONTWRITEBYTECODE=1 python3 -m unittest discover -s harness/architecture/tests -p 'test_*.py' -v
"""
from __future__ import annotations
import contextlib
import hashlib
import io
import json
import os
from pathlib import Path
import stat
import struct
import subprocess
import sys
import tempfile
import unittest
import zlib
from unittest.mock import patch

ARCH = Path(__file__).resolve().parents[1]
REPO = ARCH.parents[1]
sys.path.insert(0, str(ARCH))
sys.path.insert(0, str(ARCH / "tests"))
sys.path.insert(0, str(ARCH.parent.parent / "extraction"))
import detect_arch  # noqa: E402
import formats  # noqa: E402
import stages  # noqa: E402
import targets  # noqa: E402
from test_multiarch import make_elf  # noqa: E402

EM_ARM, EM_MIPS, EM_X86_64 = 40, 8, 62
ARM_EABI5_SOFT = 0x05000200
MIPS32R2_O32 = 0x70001000
MIPS16_EFLAG = 0x04000000


def newc(name: str, data: bytes, mode: int, inode: int) -> bytes:
    raw = name.encode() + b"\0"
    fields = (inode, mode, 0, 0, 1, 0, len(data), 0, 0, 0, 0, len(raw), 0)
    rec = bytearray(b"070701" + b"".join(f"{v:08x}".encode() for v in fields)) + raw
    rec += b"\0" * ((-len(rec)) % 4) + data
    rec += b"\0" * ((-len(rec)) % 4)
    return bytes(rec)


def rootfs_cpio() -> bytes:
    return b"".join((newc("bin", b"", stat.S_IFDIR | 0o755, 1),
                     newc("bin/busybox", b"\x7fELF" + b"B" * 60, stat.S_IFREG | 0o755, 2),
                     newc("TRAILER!!!", b"", 0, 0)))


def trx(payload: bytes) -> bytes:
    length = 28 + len(payload)
    body = struct.pack("<I", 1 << 16) + struct.pack("<III", 28, 0, 0) + payload
    crc = (zlib.crc32(body) ^ 0xffffffff) & 0xffffffff
    return b"HDR0" + struct.pack("<II", length, crc) + body


def uimage(payload: bytes, arch: int, comp: int = 0) -> bytes:
    h = bytearray(64)
    h[:4] = b"\x27\x05\x19\x56"
    struct.pack_into(">I", h, 12, len(payload))
    struct.pack_into(">I", h, 24, zlib.crc32(payload) & 0xffffffff)
    h[29], h[31] = arch, comp
    h[32:36] = b"test"
    struct.pack_into(">I", h, 4, zlib.crc32(bytes(h)) & 0xffffffff)
    return bytes(h) + payload


class FormatIdentificationTests(unittest.TestCase):
    def test_uimage_with_trx_payload_is_a_container_chain_not_a_cpu(self):
        r = formats.identify_bytes(uimage(trx(b"x" * 64), arch=2))
        self.assertEqual(r["container_chain"], "uImage -> TRX")
        self.assertTrue(r["validated"])
        self.assertEqual(r["cpu_hint_from_container"], "arm")
        self.assertIn("hint", r["cpu_hint_note"])
        self.assertNotIn("family", r)

    def test_uimage_crc_errors_are_reported_not_raised(self):
        img = bytearray(uimage(b"payload" * 10, arch=5))
        img[70] ^= 0xff
        r = formats.identify_bytes(bytes(img))
        self.assertFalse(r["validated"])
        self.assertIn("uImage payload CRC mismatch", r["errors"])

    def test_top_level_trx_cpio_squashfs_raw_and_unknown(self):
        self.assertEqual(formats.identify_bytes(trx(b"y" * 40))["container_chain"], "TRX")
        self.assertEqual(formats.identify_bytes(rootfs_cpio())["container"], "newc CPIO")
        self.assertEqual(formats.identify_bytes(b"hsqs" + b"\0" * 100)["container"], "SquashFS")
        self.assertEqual(formats.identify_bytes(b"\0" * 50 + b"hsqs" + b"\0" * 50)["container"], "raw")
        self.assertEqual(formats.identify_bytes(b"\x00" * 128)["container"], "unknown")

    def test_newc_magic_alone_is_not_a_validated_cpio(self):
        # regression: a kernel tail starting with the bytes "070701" was reported as a validated newc CPIO
        good = formats.identify_bytes(rootfs_cpio())
        self.assertTrue(good["validated"])
        self.assertEqual(good["errors"], [])
        bad = formats.identify_bytes(b"070701" + b"x" * 200)
        self.assertFalse(bad["validated"])
        self.assertTrue(any("not a complete archive" in e for e in bad["errors"]))
        cut = formats.identify_bytes(rootfs_cpio()[:-40])          # trailer missing
        self.assertFalse(cut["validated"])

    def test_top_level_compressed_stream_is_named_not_validated(self):
        import gzip
        r = formats.identify_bytes(gzip.compress(rootfs_cpio()))
        self.assertEqual(r["container"], "gzip stream")
        self.assertFalse(r["validated"])

    def test_bad_trx_crc_is_an_error(self):
        t = bytearray(trx(b"z" * 40))
        t[40] ^= 1
        r = formats.identify_bytes(bytes(t))
        self.assertTrue(any("TRX" in e for e in r["errors"]))
        self.assertFalse(r["validated"])


class ExtractionEntryPointTests(unittest.TestCase):
    def run_extract(self, data: bytes, tmp: Path) -> tuple[int, str, dict]:
        fw = tmp / "fw.bin"
        fw.write_bytes(data)
        p = subprocess.run([sys.executable, "-I", str(REPO / "extraction/extract.py"), str(fw),
                            str(tmp / "rootfs"), str(tmp / "work"), str(tmp / "report.json")],
                           capture_output=True, text=True, timeout=120)
        rep = json.loads((tmp / "report.json").read_text()) if (tmp / "report.json").is_file() else {}
        return p.returncode, p.stdout + p.stderr, rep

    def test_top_level_trx_with_cpio_rootfs_is_extracted(self):
        with tempfile.TemporaryDirectory() as t:
            rc, out, rep = self.run_extract(trx(rootfs_cpio()), Path(t))
            self.assertEqual(rc, 0, out)
            self.assertEqual(rep["container_format"], "TRX -> newc CPIO initramfs")
            self.assertTrue((Path(t) / "rootfs/bin/busybox").read_bytes().startswith(b"\x7fELF"))

    def test_uimage_none_payload_with_cpio_rootfs_is_extracted(self):
        with tempfile.TemporaryDirectory() as t:
            rc, out, rep = self.run_extract(uimage(rootfs_cpio(), arch=5, comp=0), Path(t))
            self.assertEqual(rc, 0, out)
            self.assertTrue(rep["container_format"].startswith("uImage"))

    def test_large_cpio_is_parsed_once_not_once_per_member(self):
        # regression: every member header was parsed as a separate archive and kept in memory; a 62 MB OpenWrt
        # initramfs (busybox late in the archive) exhausted the machine's memory
        import extract
        members = [newc("bin", b"", stat.S_IFDIR | 0o755, 1)]
        members += [newc(f"f{i}", b"d" * 64, stat.S_IFREG | 0o644, 10 + i) for i in range(400)]
        members += [newc("bin/busybox", b"\x7fELF" + b"B" * 60, stat.S_IFREG | 0o755, 2), newc("TRAILER!!!", b"", 0, 0)]
        data = b"".join(members)
        calls = []
        real = extract._parse_newc_at
        with patch.object(extract, "_parse_newc_at", side_effect=lambda d, s: calls.append(s) or real(d, s)), \
                tempfile.TemporaryDirectory() as t:
            r = extract._extract_cpio(data, Path(t) / "rootfs")
        self.assertEqual(calls, [0])
        self.assertEqual(r["archive_entries"], 402)
        self.assertEqual(extract._newc_end(data, 0), len(data))

    def test_no_rootfs_exits_3_with_reason_and_refuses_existing_output(self):
        with tempfile.TemporaryDirectory() as t:
            rc, out, rep = self.run_extract(b"\x00" * 4096, Path(t))
            self.assertEqual(rc, 3, out)
            self.assertEqual(rep["status"], "failed")
            self.assertIn("no validated newc CPIO", rep["reason"])
            rc2, out2, _ = self.run_extract(b"\x00" * 16, Path(t))      # work dir now exists
            self.assertEqual(rc2, 2)
            self.assertIn("refusing to overwrite", out2)


def fake_rootfs(tmp: Path, *, machine: int, encoding: int = 1, flags: int = 0, mips_ases: int = 0,
                fp_code: int = 3, extra: dict[str, bytes] | None = None) -> Path:
    root = tmp / "rootfs"
    (root / "bin").mkdir(parents=True)
    bb = make_elf(root / "bin/busybox", machine=machine, encoding=encoding, flags=flags, mips_ases=mips_ases,
                  fp_code=fp_code)
    bb.chmod(0o755)
    for rel, data in (extra or {}).items():
        (root / rel).parent.mkdir(parents=True, exist_ok=True)
        (root / rel).write_bytes(data)
        (root / rel).chmod(0o755)
    return root


class ArchitectureDetectionTests(unittest.TestCase):
    def detect(self, root: Path, env: dict[str, str] | None = None) -> dict:
        with patch.dict(os.environ, env or {}, clear=False):
            return detect_arch.detect(root)

    def test_arm32le_keeps_the_whole_pipeline(self):
        with tempfile.TemporaryDirectory() as t:
            root = fake_rootfs(Path(t), machine=EM_ARM, flags=ARM_EABI5_SOFT,
                               extra={"bin/unmkpkg": b"x", "bin/chkntfs": b"y"})
            r = self.detect(root)
            self.assertEqual((r["family"], r["endianness"], r["abi"], r["mips16"]), ("arm32le", "little", "eabi5", "n/a"))
            self.assertEqual(r["unsupported_stages"], {})
            self.assertTrue(r["network_supported"])
            self.assertTrue(r["qemu_user"].endswith("qemu-arm-static"))
            self.assertEqual(r["afl"], "/afl")
            self.assertEqual([x["adapter"] for x in r["local_targets"]], ["unmkpkg", "ntfs"])

    def test_mips32le_and_mips32be_are_told_apart_with_mips16(self):
        for enc, fam, qemu in ((1, "mips32le", "qemu-mipsel-static"), (2, "mips32be", "qemu-mips-static")):
            with tempfile.TemporaryDirectory() as t:
                root = fake_rootfs(Path(t), machine=EM_MIPS, encoding=enc, flags=MIPS32R2_O32 | MIPS16_EFLAG,
                                   mips_ases=0x400)
                info = detect_arch.identify_elf(root / "bin/busybox")
                self.assertEqual(detect_arch.family_of(info), fam)
                self.assertEqual(detect_arch.mips16_of(info), "yes")
                r = self.detect(root)
                self.assertEqual((r["family"], r["abi"], r["isa"], r["float_abi"], r["mips16"]),
                                 (fam, "o32", "mips32r2", "soft", "yes"))
                self.assertTrue(r["qemu_user"].endswith(qemu))
                self.assertEqual(set(r["unsupported_stages"]), set(stages.NETWORK_STAGES))
                # no local-input adapter in this rootfs: nothing to fuzz -> not supported, with the reason
                self.assertFalse(r["supported"])
                self.assertIn("no local-input adapter matched", r["reason"])

    def test_mips_without_mips16_reports_no(self):
        with tempfile.TemporaryDirectory() as t:
            root = fake_rootfs(Path(t), machine=EM_MIPS, encoding=2, flags=MIPS32R2_O32)
            self.assertEqual(self.detect(root)["mips16"], "no")

    def test_unsupported_cpu_and_empty_rootfs_fail_clearly(self):
        with tempfile.TemporaryDirectory() as t:
            root = fake_rootfs(Path(t), machine=EM_X86_64)
            r = self.detect(root)
            self.assertFalse(r["supported"])
            self.assertIn("no execution profile", r["reason"])
            env, js = Path(t) / "arch.env", Path(t) / "arch.json"
            with contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(io.StringIO()) as err:
                rc = detect_arch.main([str(root), str(env), str(js)])
            self.assertEqual(rc, 3)
            self.assertIn("UNSUPPORTED FIRMWARE", err.getvalue())
            self.assertIn("ARCH_SUPPORTED=0", env.read_text())
        with tempfile.TemporaryDirectory() as t:
            (Path(t) / "rootfs").mkdir()
            r = self.detect(Path(t) / "rootfs")
            self.assertEqual(r["family"], "none")
            self.assertFalse(r["supported"])

    def test_runner_override_env_and_runner_checks(self):
        with tempfile.TemporaryDirectory() as t:
            afl = Path(t) / "runner"
            afl.mkdir()
            self.assertTrue(detect_arch.check_runner(afl, "mips32le").startswith("missing"))
            (afl / "afl-fuzz").write_bytes(b"f")
            (afl / "afl-qemu-trace").write_bytes(b"runner bytes")
            self.assertIn("saptang-architecture.json", detect_arch.check_runner(afl, "mips32le"))
            m = {"schema_version": 3, "runner_family": "mips32le", "architecture": "mips", "elf_class": 32,
                 "endianness": "little", "qemu_cpu_target": "mipsel", "afl_commit": detect_arch.AFL_COMMIT,
                 "runner_file": "afl-qemu-trace", "runner_sha256": hashlib.sha256(b"runner bytes").hexdigest()}
            (afl / "saptang-architecture.json").write_text(json.dumps(m))
            self.assertEqual(detect_arch.check_runner(afl, "mips32le"), "ok")
            self.assertTrue(detect_arch.check_runner(afl, "mips32be").startswith("mismatch"))   # LE runner, BE image
            (afl / "afl-qemu-trace").write_bytes(b"tampered")
            self.assertIn("SHA256", detect_arch.check_runner(afl, "mips32le"))
            root = fake_rootfs(Path(t), machine=EM_MIPS, flags=MIPS32R2_O32)
            r = self.detect(root, {"SAPTANG_AFL_PATH_MIPS32LE": str(afl)})
            self.assertEqual(r["afl"], str(afl))
            self.assertTrue(r["afl_status"].startswith("mismatch"))

    def test_arch_env_lists_unsupported_stages_with_reasons(self):
        with tempfile.TemporaryDirectory() as t:
            root = fake_rootfs(Path(t), machine=EM_MIPS, flags=MIPS32R2_O32)
            r = self.detect(root)
            r["supported"] = True
            env = Path(t) / "arch.env"
            detect_arch.write_env(r, env)
            out = subprocess.run(["bash", "-c", f". {env} && echo \"$ARCH_FAMILY|$ARCH_UNSUPPORTED|$ARCH_REASON_dispatch\""],
                                 capture_output=True, text=True).stdout.strip().split("|")
            self.assertEqual(out[0], "mips32le")
            self.assertEqual(out[1].split(), list(stages.NETWORK_STAGES))
            self.assertIn("ARM EABI5", out[2])


class StageTableTests(unittest.TestCase):
    def test_arm_runs_everything_mips_network_scope_is_unsupported_with_reasons(self):
        self.assertEqual(stages.unsupported("arm32le"), {})
        for fam in ("mips32le", "mips32be"):
            u = stages.unsupported(fam)
            self.assertEqual(tuple(u), stages.NETWORK_STAGES)
            self.assertTrue(all(len(v) > 30 and "{fam}" not in v for v in u.values()))
            for s in ("unpack", "arch", "nonnet", "nonnet_wait", "summary", "result"):
                self.assertNotIn(s, u)

    def test_unknown_family_only_keeps_unpack_arch_summary_result(self):
        u = stages.unsupported("x86_6464le")
        self.assertEqual(set(stages.PIPELINE_STAGES) - set(u), {"unpack", "arch", "summary", "result"})

    def test_run_without_any_campaign_on_a_mips_image_fails(self):
        # regression: with the MIPS runner missing the only campaign failed but run.sh exited 0
        text = (REPO / "run.sh").read_text()
        start = text.index("# an image whose web stages cannot run")
        block = text[start:text.index("esac", start) + 4]
        cases = (("detect dispatch triage", "nonnet: jsonfilter ours FAILED: runner missing", 5),
                 ("detect dispatch triage", "nonnet: jsonfilter ours rc=0 execs=10 edges=3", 0),
                 ("", "nonnet: unmkpkg ours FAILED: x", 0))                      # ARM: never this check
        for unsup, line, want in cases:
            with tempfile.TemporaryDirectory() as t:
                (Path(t) / "8_nonnet/jsonfilter").mkdir(parents=True)
                (Path(t) / "8_nonnet/jsonfilter/nonnet.txt").write_text(line + "\n")
                r = subprocess.run(["bash", "-c", block + "\nexit 0"], capture_output=True, text=True,
                                   env={**os.environ, "ARCH_UNSUPPORTED": unsup, "O": t, "MET": t,
                                        "ARCH_FAMILY": "mips32be"})
                self.assertEqual(r.returncode, want, (unsup, line, r.stderr))

    def test_stage_names_match_run_sh_order(self):
        text = (REPO / "stages" / "manifest.sh").read_text()
        order = next(l for l in text.splitlines() if l.startswith("STAGE_ORDER="))
        self.assertEqual(order.split('"')[1].split(), list(stages.PIPELINE_STAGES))


OLD_NN_TARGETS = r'''
nn_targets() {
  local spec a tp c
  for spec in "unmkpkg:bin/unmkpkg sbin/unmkpkg usr/bin/unmkpkg usr/sbin/unmkpkg" "ntfs:bin/chkntfs sbin/chkntfs usr/bin/chkntfs usr/sbin/chkntfs"; do
    a=${spec%%:*}; tp=""
    for c in ${spec#*:}; do [ -f "$O/0_unpack/rootfs/$c" ] && { tp=$c; break; }; done
    [ -n "$tp" ] && echo "$a:$tp"
  done; return 0
}
nn_targets
'''


class TargetRegistryTests(unittest.TestCase):
    def test_arm_discovery_is_identical_to_the_submission_nn_targets(self):
        layouts = ({"bin/unmkpkg": b"a", "bin/chkntfs": b"b"}, {"usr/sbin/unmkpkg": b"a", "sbin/unmkpkg": b"c"},
                   {"usr/bin/chkntfs": b"b"}, {},
                   # MIPS-only adapters' binaries (busybox, fwtool, jsonfilter) present on an ARM image: same output
                   {"bin/unmkpkg": b"a", "bin/busybox": b"d", "usr/bin/fwtool": b"e", "usr/bin/jsonfilter": b"f"})
        for files in layouts:
            with tempfile.TemporaryDirectory() as t:
                root = Path(t) / "0_unpack/rootfs"
                root.mkdir(parents=True)
                for rel, data in files.items():
                    (root / rel).parent.mkdir(parents=True, exist_ok=True)
                    (root / rel).write_bytes(data)
                old = subprocess.run(["bash", "-c", OLD_NN_TARGETS], env={**os.environ, "O": t},
                                     capture_output=True, text=True).stdout.split()
                chosen, _ = targets.discover(root, {"family": "arm32le", "profile": "arm32le"})
                self.assertEqual([f"{c['adapter']}:{c['path']}" for c in chosen], old, files)

    def test_arm_only_adapters_are_skipped_on_mips_with_reason(self):
        with tempfile.TemporaryDirectory() as t:
            root = Path(t)
            (root / "bin").mkdir()
            (root / "bin/unmkpkg").write_bytes(b"x")
            chosen, skipped = targets.discover(root, {"family": "mips32le"})
            self.assertEqual(chosen, [])
            self.assertIn("supports arm32le", skipped[0]["reason"])

    def test_jsonfilter_needs_its_validated_execution_supported_profile(self):
        # ported from multi-arch test_firmware.py test_target_adapter_registry_accepts_validated_be_profile...
        with tempfile.TemporaryDirectory() as t:
            root = Path(t)
            (root / "usr/bin").mkdir(parents=True)
            (root / "usr/bin/jsonfilter").write_bytes(b"ELF adapter fixture")
            ok = {"id": "mips32be-r2-o32-mips16-soft-dynamic", "resolution_status": "execution-supported"}
            with patch.object(targets, "resolve_target", return_value=(None, ok)):
                chosen, skipped = targets.discover(root, {"family": "mips32be"})
            self.assertEqual(chosen, [{"adapter": "jsonfilter", "path": "usr/bin/jsonfilter", "profile": ok["id"]}])
            self.assertEqual(skipped, [])
            bad = {"id": "mips32be-recognized", "resolution_status": "recognized-not-executable",
                   "resolution_reason": "MIPS ASE flags are not validated"}
            with patch.object(targets, "resolve_target", return_value=(None, bad)):
                chosen, skipped = targets.discover(root, {"family": "mips32be"})
            self.assertEqual(chosen, [])
            self.assertIn("not one this adapter was validated for", skipped[0]["reason"])
            unresolved = {"id": "mips32be-r2-o32-mips16-soft-dynamic", "resolution_status": "recognized-not-executable",
                          "resolution_reason": "runtime validation failed: missing libc"}
            with patch.object(targets, "resolve_target", return_value=(None, unresolved)):
                chosen, skipped = targets.discover(root, {"family": "mips32be"})
            self.assertEqual(skipped[0]["reason"], "runtime validation failed: missing libc")

    def test_spec_for_local_adapter_and_refusal_for_p4_adapters(self):
        out = subprocess.run([sys.executable, "-I", str(ARCH / "targets.py"), "spec", "jsonfilter"],
                             capture_output=True, text=True)
        self.assertEqual(out.returncode, 0)
        env = subprocess.run(["bash", "-c", out.stdout + 'echo "$INPUT_MODE|$TARGET_ARGS|$CORPUS"'],
                             capture_output=True, text=True).stdout.strip().split("|")
        self.assertEqual(env[0], "stdin")
        self.assertEqual(env[1], "-e @.x")
        self.assertTrue(Path(env[2]).is_dir())
        bad = subprocess.run([sys.executable, "-I", str(ARCH / "targets.py"), "spec", "unmkpkg"],
                             capture_output=True, text=True)
        self.assertEqual(bad.returncode, 2)


class ProfileRunnerConsistencyTests(unittest.TestCase):
    def test_family_runner_targets_match_profiles(self):
        profiles = json.loads((ARCH / "profiles.json").read_text())["profiles"]
        for fam, (qemu, _afl, env) in stages.FAMILIES.items():
            if fam == "arm32le":
                continue
            cpus = {p["qemu_cpu_target"] for p in profiles if p.get("runner_family") == fam}
            self.assertEqual(cpus, {qemu.replace("qemu-", "").replace("-static", "")})
            self.assertTrue(all(p.get("runner_env") == env for p in profiles
                                if p.get("runner_family") == fam and not p.get("recognition_only")))


if __name__ == "__main__":
    unittest.main()

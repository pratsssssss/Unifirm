from __future__ import annotations
import contextlib
import io
import hashlib
import json
import os
from pathlib import Path
import struct
import sys
import tempfile
import unittest
from unittest.mock import patch

ARCH = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ARCH))
sys.path.insert(0, str(ARCH / 'tests'))
import fuzz
import validate_integration
from elf import ElfError, UnsupportedElfError, identify_elf, parse_elf
from architecture import _MIPS_ISA_FLAGS
from resolve import ProfileError, load_profiles, resolve_profile

def make_elf(path: Path, *, machine: int, elf_class: int = 32, encoding: int = 1, flags: int = 0, fp_code: int = 5, interp: bytes | None = None, file_type: int = 2, dynamic: str | None = None, mips_sizes: tuple[int, int, int] = (1, 1, 0), mips_flags1: int = 0, mips_isa_ext: int = 0, mips_ases: int = 0, mips_isa_level: int = 32, mips_isa_revision: int = 2, mips_abi_flags: bool = True) -> Path:
    endian = "<" if encoding == 1 else ">"
    phoff = 52 if elf_class == 32 else 64
    phentsize = 32 if elf_class == 32 else 56
    shentsize = 40 if elf_class == 32 else 64
    payload = bytearray(640)
    phdrs = []
    if machine == 8 and mips_abi_flags:
        payload[256:280] = struct.pack(endian + "HBBBBBBIIII", 0, mips_isa_level, mips_isa_revision, *mips_sizes, fp_code, mips_isa_ext, mips_ases, mips_flags1, 0)
        phdrs.append((0x70000003, 256, 0, 0, 24, 24, 4, 8))
    if interp is not None:
        payload[320:320 + len(interp)] = interp
        phdrs.append((3, 320, 0, 0, len(interp), len(interp), 4, 1))
    dynamic_mode = dynamic or ("empty" if interp is not None else None)
    if dynamic_mode:
        if dynamic_mode == "needed":
            entries = ((1, 0), (5, 0x3000), (10, 8), (0, 0))
        elif dynamic_mode == "malformed":
            entries = ((1, 0), (5, 0x3000), (10, 8))
        elif dynamic_mode == "empty":
            entries = ((0, 0),)
        else:
            raise ValueError(dynamic_mode)
        entry_fmt = endian + "iI" if elf_class == 32 else endian + "qQ"
        entry_size = 8 if elf_class == 32 else 16
        dynbytes = b"".join(struct.pack(entry_fmt, *entry) for entry in entries)
        payload[384:384 + len(dynbytes)] = dynbytes
        phdrs.append((2, 384, 0, 0, len(dynbytes), len(dynbytes), 4, 4))
        if dynamic_mode == "needed":
            payload[448:456] = b"libc.so\0"
            phdrs.append((1, 448, 0x3000, 0x3000, 8, 8, 4, 1))
    if elf_class == 32:
        hdr = struct.pack(endian + "HHIIIIIHHHHHH", file_type, machine, 1, 0x1000,
                          phoff if phdrs else 0, 0, flags, 52, phentsize,
                          len(phdrs), shentsize, 0, 0)
        phfmt = endian + "IIIIIIII"
    else:
        hdr = struct.pack(endian + "HHIQQQIHHHHHH", file_type, machine, 1, 0x1000,
                          phoff if phdrs else 0, 0, flags, 64, phentsize,
                          len(phdrs), shentsize, 0, 0)
        phfmt = endian + "IIQQQQQQ"
    payload[:16] = b"\x7fELF" + bytes((1 if elf_class == 32 else 2, encoding, 1, 0, 0)) + b"\0" * 7
    payload[16:16 + len(hdr)] = hdr
    for index, values in enumerate(phdrs):
        ptype, offset, vaddr, paddr, filesz, memsz, flags_value, align = values
        if elf_class == 32:
            record = struct.pack(phfmt, ptype, offset, vaddr, paddr, filesz, memsz, flags_value, align)
        else:
            record = struct.pack(phfmt, ptype, flags_value, offset, vaddr, paddr, filesz, memsz, align)
        pos = phoff + index * phentsize
        payload[pos:pos + len(record)] = record
    path.write_bytes(payload)
    return path

def make_section_elf(path: Path, *, elf_class: int = 32, encoding: int = 1) -> Path:
    endian = "<" if encoding == 1 else ">"
    ehsize, phentsize, shentsize = ((52, 32, 40) if elf_class == 32 else (64, 56, 64))
    shoff = ehsize
    names = b"\0.shstrtab\0.text\0"
    name_offset = shoff + 3 * shentsize
    text_offset = name_offset + len(names)
    if elf_class == 32:
        header = struct.pack(endian + "HHIIIIIHHHHHH", 2, 62 if encoding == 2 else 3,
                             1, 0x1000, 0, shoff, 0, ehsize, phentsize, 0,
                             shentsize, 3, 1)
        shfmt = endian + "IIIIIIIIII"
    else:
        header = struct.pack(endian + "HHIQQQIHHHHHH", 2, 62, 1, 0x1000, 0,
                             shoff, 0, ehsize, phentsize, 0, shentsize, 3, 1)
        shfmt = endian + "IIQQQQIIQQ"
    payload = bytearray(text_offset + 4)
    payload[:16] = b"\x7fELF" + bytes((1 if elf_class == 32 else 2, encoding, 1, 0, 0)) + b"\0" * 7
    payload[16:16 + len(header)] = header
    sections = (
        (0, 0, 0, 0, 0, 0, 0, 0, 0, 0),
        (1, 3, 0, 0, name_offset, len(names), 0, 0, 1, 0),
        (11, 1, 6, 0x1000, text_offset, 4, 0, 0, 4, 0),
    )
    for i, values in enumerate(sections):
        struct.pack_into(shfmt, payload, shoff + i * shentsize, *values)
    payload[name_offset:name_offset + len(names)] = names
    payload[text_offset:] = b"TEXT"
    path.write_bytes(payload)
    return path

class ElfDetectionTests(unittest.TestCase):
    def setUp(self) -> None:
        self.temp = tempfile.TemporaryDirectory()
        self.root = Path(self.temp.name)
        self.profiles = load_profiles()
    def tearDown(self) -> None:
        self.temp.cleanup()
    def test_generic_elf32_and_elf64_both_endian_parsing(self) -> None:
        for elf_class, encoding, machine in ((32, 1, 3), (32, 2, 62),
                                             (64, 1, 62), (64, 2, 62)):
            with self.subTest(elf_class=elf_class, encoding=encoding):
                info = parse_elf(make_elf(self.root / f"generic-{elf_class}-{encoding}",
                                          machine=machine, elf_class=elf_class,
                                          encoding=encoding, file_type=1))
                self.assertEqual((info.elf_class, info.endianness),
                                 (elf_class, "little" if encoding == 1 else "big"))
                self.assertEqual((info.file_type, info.entry), (1, 0x1000))
                self.assertEqual(info.phnum, 0)

    def test_section_headers_and_extended_numbering_are_checked(self) -> None:
        for elf_class, encoding in ((32, 1), (32, 2), (64, 1), (64, 2)):
            with self.subTest(elf_class=elf_class, encoding=encoding):
                info = parse_elf(make_section_elf(self.root / f"sections-{elf_class}-{encoding}",
                                                  elf_class=elf_class, encoding=encoding))
                self.assertEqual(info.shnum, 3)
                self.assertEqual(info.shstrndx, 1)
                self.assertEqual([section.name for section in info.section_headers],
                                 ["", ".shstrtab", ".text"])
        malformed = make_section_elf(self.root / "section-oob")
        raw = bytearray(malformed.read_bytes())
        struct.pack_into("<I", raw, 52 + 2 * 40 + 16, 0xfffffff0)
        malformed.write_bytes(raw)
        with self.assertRaisesRegex(ElfError, "section 2 is outside"):
            parse_elf(malformed)

        # ELF extended section numbering uses section zero only when the table is large.
        count = 0xFF01
        shoff, entsize = 52, 40
        str_index = 0xFF00
        str_offset = shoff + count * entsize
        names = b"\0"
        hdr = struct.pack("<HHIIIIIHHHHHH", 2, 3, 1, 0, 0, shoff, 0,
                          52, 32, 0, entsize, 0, 0xffff)
        data = bytearray(str_offset + len(names))
        data[:16] = b"\x7fELF" + bytes((1, 1, 1, 0, 0)) + b"\0" * 7
        data[16:52] = hdr
        struct.pack_into("<IIIIIIIIII", data, shoff, 0, 0, 0, 0, 0, count,
                         str_index, 0, 0, 0)
        struct.pack_into("<IIIIIIIIII", data, shoff + str_index * entsize,
                         0, 3, 0, 0, str_offset, len(names), 0, 0, 1, 0)
        data[str_offset:] = names
        extended = self.root / "extended-section-numbering"
        extended.write_bytes(data)
        parsed = parse_elf(extended)
        self.assertEqual((parsed.shnum, parsed.shstrndx), (count, str_index))

        truncated = self.root / "truncated-section-table"
        truncated.write_bytes(extended.read_bytes()[:shoff + count * entsize - 1])
        with self.assertRaisesRegex(ElfError, "section-header table"):
            parse_elf(truncated)

    def test_extended_program_header_numbering_is_bounds_checked(self) -> None:
        count, phoff, phsize, shoff = 0xFFFF, 52, 32, 52 + 0xFFFF * 32
        total = shoff + 40
        data = bytearray(total)
        header = struct.pack("<HHIIIIIHHHHHH", 1, 3, 1, 0, phoff, shoff, 0,
                             52, phsize, 0xFFFF, 40, 1, 0)
        data[:16] = b"\x7fELF" + bytes((1, 1, 1, 0, 0)) + b"\0" * 7
        data[16:52] = header
        # PT_NULL headers carry no file ranges; the extended count lives in sh_info.
        struct.pack_into("<IIIIIIIIII", data, shoff, 0, 0, 0, 0, 0, 0, 0, count, 0, 0)
        path = self.root / "extended-phdr"
        path.write_bytes(data)
        parsed = parse_elf(path)
        self.assertEqual(parsed.phnum, count)
        self.assertEqual(len(parsed.program_headers), count)
        truncated = self.root / "extended-phdr-truncated"
        truncated.write_bytes(data[:-1])
        with self.assertRaisesRegex(ElfError, "program-header table|section header zero"):
            parse_elf(truncated)

    def test_dynamic_needed_strings_are_decoded_and_malformed_offsets_rejected(self) -> None:
        target = make_elf(self.root / "valid-dynamic-needed", machine=8,
                          flags=0x70001007, dynamic="needed")
        info = parse_elf(target)
        self.assertEqual(info.dynamic_needed, ("libc.so",))
        self.assertTrue(info.has_dynamic_segment)
        self.assertTrue(info.has_dynamic_metadata)
        raw = bytearray(target.read_bytes())
        # DT_NEEDED's d_val is out of range of DT_STRSZ.
        struct.pack_into("<I", raw, 384 + 4, 0xffff)
        target.write_bytes(raw)
        with self.assertRaisesRegex(ElfError, "dynamic string offset"):
            parse_elf(target)

    def test_arm32_little_eabi5_and_interpreter(self) -> None:
        path = make_elf(self.root / "arm", machine=40, flags=0x05000000, interp=b"/lib/ld-linux.so.3\0")
        info = identify_elf(path)
        self.assertEqual((info.elf_class, info.endianness, info.machine_name, info.abi), (32, "little", "arm", "eabi5"))
        self.assertEqual(info.interpreter, "/lib/ld-linux.so.3")
        self.assertEqual(resolve_profile(info, self.profiles)["id"], "arm32le")
    def test_mips32le_r1_is_identified_and_profiled_without_revision_guessing(self) -> None:
        valid = identify_elf(make_elf(
            self.root / "mipsle-r1-soft", machine=8, flags=0x50001007,
            fp_code=3, mips_sizes=(1, 0, 0), mips_isa_level=32,
            mips_isa_revision=1))
        self.assertEqual((valid.isa, valid.abi, valid.float_abi),
                         ("mips32r1", "o32", "soft"))
        self.assertEqual(resolve_profile(valid, self.profiles)["id"],
                         "mips32le-r1-o32-static")
        contradictory = make_elf(
            self.root / "mipsle-r1-conflict", machine=8, flags=0x50001007,
            fp_code=3, mips_sizes=(1, 0, 0), mips_isa_level=32,
            mips_isa_revision=0)
        with self.assertRaisesRegex(ElfError, "disagree"):
            identify_elf(contradictory)
        self.assertEqual(_MIPS_ISA_FLAGS[0x50000000], "mips32r1")

    def test_mips32le_r2_o32_fpxx(self) -> None:
        info = identify_elf(make_elf(self.root / "mips", machine=8, flags=0x70001007))
        self.assertEqual((info.elf_class, info.endianness, info.machine_name), (32, "little", "mips"))
        self.assertEqual((info.abi, info.isa, info.float_abi, info.interpreter), ("o32", "mips32r2", "fpxx", None))
        profile = resolve_profile(info, self.profiles)
        self.assertEqual(profile["id"], "mips32le-r2-o32-static")
        self.assertEqual(profile["qemu_cpu_target"], "mipsel")
    def test_openwrt_mips16_soft_float_dynamic_profile_is_exact_and_requires_runtime(self) -> None:
        target = make_elf(
            self.root / "openwrt-mips16", machine=8,
            flags=0x74001005, fp_code=3, mips_sizes=(1, 0, 0),
            mips_ases=0x00000400,
            interp=b"/lib/ld-musl-mipsel-sf.so.1\0", dynamic="needed")
        info = identify_elf(target)
        self.assertEqual((info.abi, info.isa, info.float_abi),
                         ("o32", "mips32r2", "soft"))
        self.assertEqual((info.mips_eflags_ase, info.mips_isa_ext, info.mips_ases),
                         (0x04000000, 0, 0x00000400))
        supported = resolve_profile(info, self.profiles)
        self.assertEqual(supported["id"], "mips32le-r2-o32-mips16-soft-dynamic")
        self.assertEqual(supported["resolution_status"], "recognized-not-executable")
        self.assertIn("runtime sysroot", supported["resolution_reason"])

        other_ase = identify_elf(make_elf(
            self.root / "openwrt-other-ase", machine=8,
            flags=0x78001005, fp_code=3, mips_sizes=(1, 0, 0),
            mips_ases=0x00000800,
            interp=b"/lib/ld-musl-mipsel-sf.so.1\0", dynamic="needed"))
        rejected = resolve_profile(other_ase, self.profiles)
        self.assertEqual(rejected["resolution_status"], "recognized-not-executable")
        self.assertIn("ASE", rejected["resolution_reason"])

        pie = identify_elf(make_elf(
            self.root / "openwrt-mips16-pie", machine=8,
            flags=0x74001005, fp_code=3, mips_sizes=(1, 0, 0),
            mips_ases=0x00000400,
            interp=b"/lib/ld-musl-mipsel-sf.so.1\0", dynamic="needed",
            file_type=3))
        # the ET_EXEC profile alone still refuses ET_DYN ...
        et_exec_only = [p for p in self.profiles if p["id"] != "mips32le-r2-o32-mips16-soft-pie"]
        pie_profile = resolve_profile(pie, et_exec_only)
        self.assertEqual(pie_profile["resolution_status"], "recognized-not-executable")
        self.assertIn("ET_DYN", pie_profile["resolution_reason"])
        self.assertNotIn("ASE flags", pie_profile["resolution_reason"])
        # ... and a PIE resolves to the separate PIE profile (same runtime/ABI/ASE validation, ELF type 3 only)
        pie_profile = resolve_profile(pie, self.profiles)
        self.assertEqual(pie_profile["id"], "mips32le-r2-o32-mips16-soft-pie")
        self.assertEqual(pie_profile["resolution_status"], "recognized-not-executable")
        self.assertIn("runtime sysroot", pie_profile["resolution_reason"])

        without_mips16_profile = [p for p in self.profiles
                                  if p["id"] not in ("mips32le-r2-o32-mips16-soft-dynamic",
                                                     "mips32le-r2-o32-mips16-soft-pie")]
        only_pie = [p for p in self.profiles if p["id"] != "mips32le-r2-o32-mips16-soft-dynamic"]
        exec_vs_pie = resolve_profile(info, only_pie)          # ET_EXEC against the PIE-only capability
        self.assertEqual(exec_vs_pie["resolution_status"], "recognized-not-executable")
        self.assertIn("ET_DYN only, not ET_EXEC", exec_vs_pie["resolution_reason"])
        legacy = resolve_profile(info, without_mips16_profile)
        self.assertEqual(legacy["resolution_status"], "recognized-not-executable")
        self.assertIn("ASE", legacy["resolution_reason"])

    def test_mips32be_mips16_soft_dynamic_profile_is_exact_and_et_exec_only(self) -> None:
        target = make_elf(
            self.root / "mips32be-mips16", machine=8, encoding=2,
            flags=0x74001005, fp_code=3, mips_sizes=(1, 0, 0),
            mips_ases=0x00000400,
            interp=b"/lib/ld-musl-mips-sf.so.1\0", dynamic="needed")
        info = identify_elf(target)
        self.assertEqual((info.elf_class, info.endianness, info.abi, info.isa, info.float_abi),
                         (32, "big", "o32", "mips32r2", "soft"))
        self.assertEqual((info.file_type, info.mips_eflags_ase, info.mips_isa_ext, info.mips_ases),
                         (2, 0x04000000, 0, 0x00000400))
        profile = resolve_profile(info, self.profiles)
        self.assertEqual(profile["id"], "mips32be-r2-o32-mips16-soft-dynamic")
        self.assertEqual(profile["runner_family"], "mips32be")
        self.assertEqual(profile["runner_env"], "SAPTANG_AFL_PATH_MIPS32BE")
        self.assertEqual(profile["resolution_status"], "recognized-not-executable")
        self.assertIn("runtime sysroot", profile["resolution_reason"])

        pie = identify_elf(make_elf(
            self.root / "mips32be-mips16-pie", machine=8, encoding=2,
            flags=0x74001005, fp_code=3, mips_sizes=(1, 0, 0),
            mips_ases=0x00000400, interp=b"/lib/ld-musl-mips-sf.so.1\0",
            dynamic="needed", file_type=3))
        et_exec_only = [p for p in self.profiles if p["id"] != "mips32be-r2-o32-mips16-soft-pie"]
        rejected_pie = resolve_profile(pie, et_exec_only)
        self.assertEqual(rejected_pie["resolution_status"], "recognized-not-executable")
        self.assertIn("ET_DYN", rejected_pie["resolution_reason"])
        self.assertNotIn("ASE flags", rejected_pie["resolution_reason"])
        pie_profile = resolve_profile(pie, self.profiles)
        self.assertEqual(pie_profile["id"], "mips32be-r2-o32-mips16-soft-pie")
        self.assertIn("runtime sysroot", pie_profile["resolution_reason"])

        wrong_ase = identify_elf(make_elf(
            self.root / "mips32be-mips16-wrong-ase", machine=8, encoding=2,
            flags=0x78001005, fp_code=3, mips_sizes=(1, 0, 0),
            mips_ases=0x00000800, interp=b"/lib/ld-musl-mips-sf.so.1\0",
            dynamic="needed"))
        rejected_ase = resolve_profile(wrong_ase, self.profiles)
        self.assertEqual(rejected_ase["resolution_status"], "recognized-not-executable")
        self.assertIn("ASE", rejected_ase["resolution_reason"])

    def test_mips32be_r1_o32_soft_and_fp32_profiles(self) -> None:
        for fp_abi, code, sizes in (("soft", 3, (1, 0, 0)),
                                   ("double", 1, (1, 1, 0))):
            with self.subTest(fp_abi=fp_abi):
                info = identify_elf(make_elf(
                    self.root / f"mipsbe-r1-{fp_abi}", machine=8, encoding=2,
                    flags=0x50001007, fp_code=code, mips_sizes=sizes,
                    mips_isa_level=32, mips_isa_revision=1))
                profile = resolve_profile(info, self.profiles)
                self.assertEqual(info.isa, "mips32r1")
                self.assertEqual(profile["id"], "mips32be-r1-o32-static")
                self.assertEqual(profile["qemu_cpu_target"], "mips")
                self.assertEqual(profile["resolution_status"], "execution-supported")

    def test_mips32be_r2_o32_soft_static_resolves_to_big_endian_capability(self) -> None:
        target = make_elf(self.root / "mipsbe-soft", machine=8, encoding=2,
                          flags=0x70001007, fp_code=3, mips_sizes=(1, 0, 0),
                          mips_flags1=1)
        info = identify_elf(target)
        self.assertEqual((info.elf_class, info.endianness, info.machine_name),
                         (32, "big", "mips"))
        self.assertEqual((info.abi, info.isa, info.float_abi), ("o32", "mips32r2", "soft"))
        self.assertEqual((info.mips_gpr_size, info.mips_cpr1_size, info.mips_flags1),
                         (1, 0, 1))
        profile = resolve_profile(info, self.profiles)
        self.assertEqual(profile["id"], "mips32be-r2-o32-static")
        self.assertEqual(profile["qemu_cpu_target"], "mips")
        self.assertEqual(profile["runner_env"], "SAPTANG_AFL_PATH_MIPS32BE")
        self.assertEqual(profile["resolution_status"], "execution-supported")

    def test_mips32be_profile_is_tuple_driven_for_fp_abi_variants(self) -> None:
        tuples = (
            ("soft", (1, 0, 0)),
            ("fpxx", (1, 1, 0)),
            ("single", (1, 1, 0)),
        )
        for fp_abi, sizes in tuples:
            with self.subTest(fp_abi=fp_abi):
                info = identify_elf(make_elf(self.root / f"mipsbe-{fp_abi}", machine=8,
                                             encoding=2, flags=0x70001007,
                                             fp_code={"soft":3,"fpxx":5,"single":2}[fp_abi],
                                             mips_sizes=sizes))
                profile = resolve_profile(info, self.profiles)
                self.assertEqual(profile["id"], "mips32be-r2-o32-static")
                self.assertEqual(profile["resolution_status"], "execution-supported")
        fp64 = identify_elf(make_elf(self.root / "mipsbe-fp64", machine=8,
                                     encoding=2, flags=0x70001207, fp_code=6,
                                     mips_sizes=(1, 2, 0)))
        self.assertEqual(fp64.float_abi, "fp64")
        self.assertEqual(resolve_profile(fp64, self.profiles)["resolution_status"],
                         "recognized-not-executable")

    def test_mips32be_without_abi_flags_is_recognized_without_fp_inference(self) -> None:
        info = identify_elf(make_elf(self.root / "mipsbe-no-abiflags", machine=8,
                                     encoding=2, flags=0x50001007,
                                     mips_abi_flags=False))
        self.assertEqual((info.abi, info.isa), ("o32", "mips32r1"))
        self.assertIsNone(info.float_abi)
        self.assertFalse(info.mips_abi_flags_present)
        profile = resolve_profile(info, self.profiles)
        self.assertEqual(profile["resolution_status"], "recognized-not-executable")

    def test_mips32be_recognizes_unvalidated_isa_fp_and_dynamic_variants(self) -> None:
        r1 = identify_elf(make_elf(self.root / "mipsbe-r1", machine=8, encoding=2,
                                   flags=0x50001007, fp_code=3, mips_sizes=(1, 0, 0),
                                   mips_isa_revision=1))
        r1_profile = resolve_profile(r1, self.profiles)
        self.assertEqual(r1.isa, "mips32r1")
        self.assertEqual(r1_profile["resolution_status"], "execution-supported")
        self.assertEqual(r1_profile["id"], "mips32be-r1-o32-static")

        fp_codes = {0: "any", 1: "double", 2: "single", 3: "soft",
                    4: "old64", 5: "fpxx", 6: "fp64", 7: "fp64a"}
        for code, name in fp_codes.items():
            with self.subTest(fp_code=code):
                info = identify_elf(make_elf(self.root / f"mipsbe-fp-{code}", machine=8,
                                             encoding=2, flags=0x70001007,
                                             fp_code=code))
                self.assertEqual(info.float_abi, name)

        dynamic = identify_elf(make_elf(self.root / "mipsbe-dynamic", machine=8,
                                        encoding=2, flags=0x70001007, fp_code=3,
                                        mips_sizes=(1, 0, 0), dynamic="needed"))
        self.assertTrue(dynamic.has_dynamic_segment)
        self.assertTrue(dynamic.has_dynamic_dependencies)
        profile = resolve_profile(dynamic, self.profiles)
        self.assertEqual(profile["resolution_status"], "recognized-not-executable")
        self.assertIn("dynamic", profile["resolution_reason"])
        dyn = identify_elf(make_elf(self.root / "mipsbe-et-dyn", machine=8,
                                    encoding=2, flags=0x70001007, fp_code=3,
                                    mips_sizes=(1, 0, 0), file_type=3))
        dyn_profile = resolve_profile(dyn, self.profiles)
        self.assertEqual(dyn_profile["resolution_status"], "recognized-not-executable")
        self.assertIn("dynamic", dyn_profile["resolution_reason"])

        eabi32 = identify_elf(make_elf(self.root / "mipsbe-eabi32", machine=8,
                                       encoding=2, flags=0x70003007, fp_code=3,
                                       mips_sizes=(1, 0, 0)))
        self.assertEqual(eabi32.abi, "eabi32")
        eabi_profile = resolve_profile(eabi32, self.profiles)
        self.assertEqual(eabi_profile["resolution_status"], "recognized-not-executable")

    def test_mips_abi_flags1_known_oddspreg_and_unknown_bits(self) -> None:
        valid = identify_elf(make_elf(self.root / "oddspreg", machine=8,
                                      encoding=2, flags=0x70001007,
                                      fp_code=3, mips_sizes=(1, 0, 0),
                                      mips_flags1=1))
        self.assertEqual(valid.mips_flags1, 1)
        bad = make_elf(self.root / "unknown-flags1", machine=8, encoding=2,
                       flags=0x70001007, fp_code=3, mips_sizes=(1, 0, 0),
                       mips_flags1=2)
        unsupported = identify_elf(bad)
        self.assertTrue(any("flags1" in reason for reason in unsupported.identification_reasons))
        self.assertEqual(resolve_profile(unsupported, self.profiles)["resolution_status"],
                         "recognized-not-executable")

    def test_mips_isa_flag_mapping_and_rejects_unvalidated_isa(self) -> None:
        self.assertEqual(_MIPS_ISA_FLAGS[0x50000000], "mips32r1")
        self.assertEqual(_MIPS_ISA_FLAGS[0x70000000], "mips32r2")
        self.assertEqual(_MIPS_ISA_FLAGS[0x80000000], "mips64r2")
        self.assertEqual(_MIPS_ISA_FLAGS[0x90000000], "mips32r6")
        cases = ((0x80001007, 64, 2, "mips64r2"),
                 (0x90001007, 32, 6, "mips32r6"))
        for flags, level, revision, expected in cases:
            with self.subTest(flags=hex(flags)):
                info = identify_elf(make_elf(self.root / hex(flags), machine=8, flags=flags,
                                              mips_isa_level=level, mips_isa_revision=revision))
                self.assertEqual(info.isa, expected)
                self.assertEqual(resolve_profile(info, self.profiles)["resolution_status"],
                                 "recognized-not-executable")
        contradictory = make_elf(self.root / "mips-isa-conflict", machine=8,
                                 flags=0x80001007, mips_isa_level=32, mips_isa_revision=2)
        with self.assertRaisesRegex(ElfError, "disagree"):
            identify_elf(contradictory)

    def test_mips_rejects_truncated_abi_flags_and_extensions(self) -> None:
        truncated = make_elf(self.root / "mips-truncated", machine=8, flags=0x70001007)
        raw = bytearray(truncated.read_bytes())
        struct.pack_into("<I", raw, 52 + 16, 8)
        truncated.write_bytes(raw)
        with self.assertRaisesRegex(ElfError, "truncated"):
            identify_elf(truncated)
        bad_version = make_elf(self.root / "mips-bad-version", machine=8, flags=0x70001007)
        raw = bytearray(bad_version.read_bytes())
        struct.pack_into("<H", raw, 256, 1)
        bad_version.write_bytes(raw)
        with self.assertRaisesRegex(ElfError, "version"):
            identify_elf(bad_version)
        ase_flags = make_elf(self.root / "mips-ase", machine=8, flags=0x72001007)
        ase_info = identify_elf(ase_flags)
        self.assertTrue(any("ASE" in reason for reason in ase_info.identification_reasons))
        extended = make_elf(self.root / "mips-extension", machine=8, flags=0x70001007)
        raw = bytearray(extended.read_bytes())
        struct.pack_into("<I", raw, 264, 1)
        extended.write_bytes(raw)
        extension_info = identify_elf(extended)
        self.assertTrue(any("extension" in reason for reason in extension_info.identification_reasons))

    def test_mips_profile_accepts_only_validated_static_float_tuples(self) -> None:
        variants = (("soft", 3, (1, 0, 0)), ("double", 1, (1, 1, 0)),
                    ("single", 2, (1, 1, 0)), ("fpxx", 5, (1, 1, 0)))
        for name, code, sizes in variants:
            with self.subTest(fp=name):
                info = identify_elf(make_elf(self.root / f"mips-{name}", machine=8,
                                             flags=0x70001007, fp_code=code,
                                             mips_sizes=sizes))
                self.assertEqual(resolve_profile(info, self.profiles)["id"],
                                 "mips32le-r2-o32-static")
        fp64 = identify_elf(make_elf(self.root / "mips-fp64", machine=8,
                                     flags=0x70001207, fp_code=6,
                                     mips_sizes=(1, 2, 0)))
        self.assertEqual(fp64.float_abi, "fp64")
        self.assertEqual(resolve_profile(fp64, self.profiles)["resolution_status"],
                         "recognized-not-executable")
        for code in (0, 4, 7):
            with self.subTest(code=code):
                info = identify_elf(make_elf(self.root / f"mips-fp-{code}", machine=8,
                                             flags=0x70001007, fp_code=code))
                self.assertEqual(resolve_profile(info, self.profiles)["resolution_status"],
                                 "recognized-not-executable")
        unknown = identify_elf(make_elf(self.root / "mips-fp-8", machine=8,
                                        flags=0x70001007, fp_code=8))
        self.assertIsNone(unknown.float_abi)
        self.assertTrue(unknown.identification_reasons)
        self.assertEqual(resolve_profile(unknown, self.profiles)["resolution_status"],
                         "recognized-not-executable")

    def test_elf_header_versions_and_header_size_are_validated(self) -> None:
        cases = (
            ("ei-version", 6, 2, "identification version"),
            ("e-version", 20, 2, "header version"),
            ("e-ehsize", 40, 51, "header size"),
        )
        for name, offset, value, message in cases:
            path = make_elf(self.root / name, machine=40, flags=0x05000000)
            raw = bytearray(path.read_bytes())
            if offset == 6:
                raw[offset] = value
            else:
                struct.pack_into("<I" if offset == 20 else "<H", raw, offset, value)
            path.write_bytes(raw)
            with self.subTest(name=name), self.assertRaisesRegex(ElfError, message):
                identify_elf(path)

    def test_truncated_header_and_invalid_program_header_ranges_are_rejected(self) -> None:
        short = self.root / "short-header"
        short.write_bytes(make_elf(self.root / "source-short", machine=40).read_bytes()[:51])
        with self.assertRaisesRegex(ElfError, "truncated"):
            identify_elf(short)

        cases = (
            ("table-out-of-range", 28, "<I", 0xfffffff0, "program-header table"),
            ("table-overlaps-header", 28, "<I", 0, "overlaps the ELF header"),
            ("wrong-phentsize", 42, "<H", 31, "entry size"),
            ("truncated-table", 44, "<H", 20, "program-header table"),
            ("maximum-phnum", 44, "<H", 0xffff, "extended program-header"),
        )
        for name, offset, fmt, value, message in cases:
            path = make_elf(self.root / name, machine=40, flags=0x05000000,
                            interp=b"/lib/ld-linux.so.3\0")
            raw = bytearray(path.read_bytes())
            struct.pack_into(fmt, raw, offset, value)
            path.write_bytes(raw)
            with self.subTest(name=name), self.assertRaisesRegex(ElfError, message):
                identify_elf(path)

        segment = make_elf(self.root / "segment-out-of-range", machine=40,
                           interp=b"/lib/ld-linux.so.3\0")
        raw = bytearray(segment.read_bytes())
        struct.pack_into("<I", raw, 52 + 4, 0xfffffff0)
        segment.write_bytes(raw)
        with self.assertRaisesRegex(ElfError, "program segment .*outside the file"):
            identify_elf(segment)

    def test_zero_program_header_table_requires_elf_zero_offset_sentinel(self) -> None:
        valid = make_elf(self.root / "no-program-headers", machine=40,
                         flags=0x05000000, file_type=1)
        raw = valid.read_bytes()
        self.assertEqual(struct.unpack_from("<I", raw, 28)[0], 0)
        info = identify_elf(valid)
        self.assertEqual((info.file_type, info.machine_name), (1, "arm"))
        with self.assertRaises(ProfileError):
            resolve_profile(info, self.profiles)

        for name, offset in (("inside-file", 52), ("at-eof", len(raw)),
                             ("past-eof", len(raw) + 1), ("uint32-max", 0xffffffff)):
            path = make_elf(self.root / f"no-ph-{name}", machine=40,
                            flags=0x05000000, file_type=1)
            contents = bytearray(path.read_bytes())
            struct.pack_into("<I", contents, 28, offset)
            path.write_bytes(contents)
            with self.subTest(name=name), self.assertRaisesRegex(
                    ElfError, "e_phoff.*zero"):
                identify_elf(path)

    def test_program_header_table_accepts_exact_eof_boundary(self) -> None:
        path = make_elf(self.root / "phdr-at-eof", machine=40,
                        flags=0x05000000, interp=b"/lib/ld-linux.so.3\0")
        contents = bytearray(path.read_bytes())
        count = struct.unpack_from("<H", contents, 44)[0]
        size = count * 32
        table = bytes(contents[52:52 + size])
        offset = len(contents) - size
        contents[offset:offset + size] = table
        struct.pack_into("<I", contents, 28, offset)
        path.write_bytes(contents)
        self.assertEqual(identify_elf(path).interpreter, "/lib/ld-linux.so.3")
        struct.pack_into("<I", contents, 28, offset + 1)
        path.write_bytes(contents)
        with self.assertRaisesRegex(ElfError, "program-header table"):
            identify_elf(path)

    def test_mips_recognizes_but_does_not_execute_unsupported_flags(self) -> None:
        self.assertEqual(_MIPS_ISA_FLAGS[0x50000000], "mips32r1")
        self.assertEqual(_MIPS_ISA_FLAGS[0x70000000], "mips32r2")
        self.assertEqual(_MIPS_ISA_FLAGS[0x80000000], "mips64r2")
        self.assertEqual(_MIPS_ISA_FLAGS[0x90000000], "mips32r6")
        for name, unsupported in (("abi-on32", 0x40), ("32bitmode", 0x100),
                                  ("nan2008", 0x400), ("mach", 0x10000)):
            with self.subTest(flag=name):
                info = identify_elf(make_elf(self.root / f"mips-{name}", machine=8,
                                             flags=0x70001007 | unsupported))
                self.assertTrue(info.identification_reasons)
                self.assertEqual(resolve_profile(info, self.profiles)["resolution_status"],
                                 "recognized-not-executable")
        with self.assertRaisesRegex(ElfError, "contradictory MIPS FP64"):
            identify_elf(make_elf(self.root / "mips-fp64-conflict", machine=8,
                                  flags=0x70001207, fp_code=5))
        fp64 = identify_elf(make_elf(self.root / "mips-fp64", machine=8,
                                     flags=0x70001207, fp_code=6,
                                     mips_sizes=(1, 2, 0)))
        self.assertEqual(fp64.float_abi, "fp64")
        self.assertEqual(resolve_profile(fp64, self.profiles)["resolution_status"],
                         "recognized-not-executable")

    def test_duplicate_pt_interp_is_rejected_for_arm_and_mips(self) -> None:
        for name, machine, flags, original_count, interp_index in (
                ("arm", 40, 0x05000000, 1, 0),
                ("mips", 8, 0x70001007, 2, 1)):
            path = make_elf(self.root / f"duplicate-interp-{name}", machine=machine,
                            flags=flags, interp=b"/lib/ld.so.1" + bytes((0,)))
            raw = bytearray(path.read_bytes())
            phoff = 52
            entry_size = 32
            source = phoff + interp_index * entry_size
            target = phoff + original_count * entry_size
            raw[target:target + entry_size] = raw[source:source + entry_size]
            struct.pack_into("<H", raw, 44, original_count + 1)
            path.write_bytes(raw)
            with self.subTest(machine=machine), self.assertRaisesRegex(ElfError, "duplicate PT_INTERP"):
                identify_elf(path)

    def test_rejects_unsupported_endian_class_machine_and_float_abi(self) -> None:
        paths = [make_elf(self.root / "mips64", machine=8, elf_class=64, flags=0x60001007), make_elf(self.root / "x64", machine=62, elf_class=64), make_elf(self.root / "armhard", machine=40, flags=0x05000400)]
        for path in paths:
            with self.subTest(path=path.name), self.assertRaises((ElfError, ProfileError)):
                resolve_profile(identify_elf(path), self.profiles)
        recognized_be = identify_elf(make_elf(self.root / "mipsbe", machine=8,
                                              encoding=2, flags=0x70001007))
        profile = resolve_profile(recognized_be, self.profiles)
        self.assertEqual(profile["resolution_status"], "execution-supported")
        self.assertEqual(profile.get("qemu_cpu_target"), "mips")
        self.assertNotEqual(profile.get("qemu_cpu_target"), "mipsel")
    def test_mips_static_profile_requires_static_exec(self) -> None:
        static = identify_elf(make_elf(self.root / "static-exec", machine=8, flags=0x70001007))
        self.assertFalse(static.has_dynamic_segment)
        self.assertFalse(static.has_dynamic_dependencies)
        self.assertEqual(resolve_profile(static, self.profiles)["id"], "mips32le-r2-o32-static")

        dynamic_exec = identify_elf(make_elf(self.root / "dynamic-exec", machine=8, flags=0x70001007, dynamic="needed"))
        self.assertTrue(dynamic_exec.has_dynamic_segment)
        self.assertTrue(dynamic_exec.has_dynamic_dependencies)
        dynamic_profile = resolve_profile(dynamic_exec, self.profiles)
        self.assertEqual(dynamic_profile["resolution_status"], "recognized-not-executable")
        self.assertIn("dynamic", dynamic_profile["resolution_reason"])

        dyn = identify_elf(make_elf(self.root / "dyn-no-interp", machine=8, flags=0x70001007, file_type=3))
        self.assertIsNone(dyn.interpreter)
        dyn_profile = resolve_profile(dyn, self.profiles)
        self.assertEqual(dyn_profile["resolution_status"], "recognized-not-executable")

    def test_malformed_dynamic_metadata_is_rejected(self) -> None:
        malformed = make_elf(self.root / "malformed-dynamic", machine=8, flags=0x70001007, dynamic="malformed")
        with self.assertRaisesRegex(ElfError, "unterminated"):
            identify_elf(malformed)

    def test_rejects_dynamic_mips_and_ambiguous_profile(self) -> None:
        dynamic = make_elf(self.root / "dynamic-mips", machine=8, flags=0x70001007, interp=b"/lib/ld.so.1\0")
        dynamic_profile = resolve_profile(identify_elf(dynamic), self.profiles)
        self.assertEqual(dynamic_profile["resolution_status"], "recognized-not-executable")
        info = identify_elf(make_elf(self.root / "arm2", machine=40, flags=0x05000000))
        with self.assertRaisesRegex(ProfileError, "ambiguous"):
            resolve_profile(info, self.profiles + [dict(self.profiles[0])])
    def test_malformed_elf_is_rejected(self) -> None:
        path = self.root / "bad"
        path.write_bytes(b"not elf")
        with self.assertRaises(ElfError):
            identify_elf(path)

class CrashReplayTests(unittest.TestCase):
    def setUp(self) -> None:
        self.temp = tempfile.TemporaryDirectory()
        self.root = Path(self.temp.name)
        self.maps = self.root / "maps"
        self.maps.mkdir()
        (self.maps / "crash").write_bytes(b"\\x01\\x00")

    def tearDown(self) -> None:
        self.temp.cleanup()

    def test_expected_sigabrt_is_accepted_with_coverage_evidence(self) -> None:
        evidence = validate_integration.classify_crash_replay(
            2, "+++ Program killed by signal 6 +++", self.maps)
        self.assertEqual(evidence["returncode"], 2)
        self.assertEqual(evidence["signal"], 6)
        self.assertEqual(evidence["coverage_sha256"],
                         hashlib.sha256((self.maps / "crash").read_bytes()).hexdigest())

    def test_timeout_normal_exit_unexpected_signal_and_launcher_failure_are_rejected(self) -> None:
        cases = (
            (1, "+++ Program timed off +++", "timed out"),
            (3, "+++ Program killed by signal 6 +++\\n+++ Program timed off +++", "timed out"),
            (1, "afl-showmap startup failure", "launcher/infrastructure failure"),
            (0, "Program exited normally", "exited normally"),
            (2, "+++ Program killed by signal 11 +++", "unexpected signal 11"),
            (127, "afl-showmap: not found", "launcher/infrastructure failure"),
            (-9, "", "launcher/infrastructure failure"),
        )
        for status, output, reason in cases:
            with self.subTest(status=status, reason=reason), self.assertRaisesRegex(
                    RuntimeError, reason):
                validate_integration.classify_crash_replay(status, output, self.maps)

    def test_crash_replay_command_uses_isolated_testcase_runner_target_and_timeout(self) -> None:
        afl = self.root / "mips runner"
        target = self.root / "mips target"
        replay_dir = self.root / "selected crash"
        replay_dir.mkdir()
        testcase = replay_dir / "id:000001,sig:06"
        testcase.write_bytes(b"A")
        map_dir = self.root / "replay map"
        command = validate_integration.build_crash_replay_command(
            afl, target, testcase, map_dir, timeout_ms=10000)
        self.assertEqual(command, [
            str(afl / "afl-showmap"), "-Q", "-t", "10000",
            "-i", str(replay_dir), "-o", str(map_dir), "--", str(target),
        ])
        self.assertEqual(list(replay_dir.iterdir()), [testcase])
        with self.assertRaisesRegex(ValueError, "timeout must be positive"):
            validate_integration.build_crash_replay_command(
                afl, target, testcase, map_dir, timeout_ms=0)

class ArtifactPathTests(unittest.TestCase):
    def setUp(self) -> None:
        self.temp = tempfile.TemporaryDirectory()
        self.root = Path(self.temp.name)
        self.safe = self.root / "tmp-root"
        self.safe.mkdir()
        self.current_repo = self.safe / "project" / "current"
        self.other_worktree = self.safe / "project" / "other"
        self.current_repo.mkdir(parents=True)
        self.other_worktree.mkdir(parents=True)
    def tearDown(self) -> None:
        self.temp.cleanup()
    def check(self, candidate: Path) -> Path:
        return validate_integration.validate_artifacts_dir(
            candidate, safe_root=self.safe,
            protected_roots=(self.current_repo, self.other_worktree))
    def test_valid_temporary_path_and_existing_path_rejection(self) -> None:
        out = self.safe / "fresh run"
        self.assertEqual(self.check(out), out)
        out.mkdir()
        marker = out / "keep"
        marker.write_text("preserve")
        with self.assertRaisesRegex(RuntimeError, "already exists"):
            self.check(out)
        self.assertEqual(marker.read_text(), "preserve")
    def test_rejects_current_and_other_worktree_paths_without_writes(self) -> None:
        for protected in (self.current_repo, self.other_worktree):
            candidate = protected / "campaign"
            with self.subTest(candidate=candidate), self.assertRaisesRegex(RuntimeError, "protected"):
                self.check(candidate)
            self.assertFalse(candidate.exists())
    def test_rejects_symlink_escapes_and_parent_traversal(self) -> None:
        links = self.safe / "links"
        links.mkdir()
        for name, target in (("current", self.current_repo), ("other", self.other_worktree)):
            link = links / name
            link.symlink_to(target, target_is_directory=True)
            with self.subTest(name=name), self.assertRaises(RuntimeError):
                self.check(link / "campaign")
            self.assertFalse((target / "campaign").exists())
        escape = self.safe / ".." / "outside-campaign"
        with self.assertRaisesRegex(RuntimeError, "safe temporary root"):
            self.check(escape)
        self.assertFalse(escape.exists())
    def test_rejects_symlinked_safe_root(self) -> None:
        link = self.root / "safe-root-link"
        link.symlink_to(self.safe, target_is_directory=True)
        with self.assertRaisesRegex(RuntimeError, "safe artifacts root must not resolve through a symlink"):
            validate_integration.validate_artifacts_dir(
                link / "new-output", safe_root=link,
                protected_roots=(self.current_repo, self.other_worktree))
    def test_rejects_path_equal_to_safe_root(self) -> None:
        with self.assertRaisesRegex(RuntimeError, "below safe temporary root"):
            self.check(self.safe)


class LauncherTests(unittest.TestCase):
    def setUp(self) -> None:
        self.temp = tempfile.TemporaryDirectory()
        self.root = Path(self.temp.name)
        self.afl = self.root / "afl-mips"
        self.afl.mkdir()
        (self.afl / "afl-qemu-trace").write_text("#!/bin/sh\nexit 0\n")
        capture = "#!/usr/bin/env python3\nimport json,os,sys\njson.dump({\"argv\":sys.argv[1:],\"afl_path\":os.getenv(\"AFL_PATH\"),\"qemu_prefix\":os.getenv(\"QEMU_LD_PREFIX\")},open(os.environ[\"CAPTURE\"],\"w\"))\n"
        (self.afl / "afl-fuzz").write_text(capture)
        manifest = {"profile_id": "mips32le-r2-o32-static", "qemu_cpu_target": "mipsel",
                    "afl_commit": "c340a022e2546488c15f85593d0f37e30eeaab3a",
                    "qemuafl_commit": "ef1cd9a8cb",
                    "runner_sha256": hashlib.sha256((self.afl / "afl-qemu-trace").read_bytes()).hexdigest()}
        (self.afl / "saptang-architecture.json").write_text(json.dumps(manifest))
        for exe in (self.afl / "afl-qemu-trace", self.afl / "afl-fuzz"):
            exe.chmod(0o755)
        self.target = make_elf(self.root / "target", machine=8, flags=0x70001007)
        self.inputs = self.root / "seeds"
        self.inputs.mkdir()
        (self.inputs / "seed").write_bytes(b"@")
        self.output = self.root / "campaign"
    def tearDown(self) -> None:
        self.temp.cleanup()
    def test_mips_runner_selection_and_stdin_delivery(self) -> None:
        capture = self.root / "capture.json"
        args = ["--target", str(self.target), "--input-dir", str(self.inputs), "--output-dir", str(self.output), "--afl-path", str(self.afl), "--duration", "3", "--env", f"CAPTURE={capture}"]
        with patch.dict(os.environ, {}, clear=True), contextlib.redirect_stdout(io.StringIO()):
            self.assertEqual(fuzz.main(args), 0)
        result = json.loads(capture.read_text())
        self.assertEqual(result["afl_path"], str(self.afl))
        self.assertIsNone(result["qemu_prefix"])
        self.assertEqual(result["argv"][-2:], ["--", str(self.target)])
        self.assertIn("-Q", result["argv"])
    def test_mips_dynamic_profile_requires_and_validates_complete_sysroot(self) -> None:
        profiles = load_profiles()
        profile = next(p for p in profiles if p["id"] == "mips32le-r2-o32-dynamic")
        target = make_elf(self.root / "mips-dynamic", machine=8, flags=0x70001007,
                          interp=b"/lib/ld.so.1\0", dynamic="needed")
        info, unresolved = __import__("resolve").resolve_target(target)
        self.assertEqual(unresolved["resolution_status"], "recognized-not-executable")
        root = self.root / "mips-sysroot"
        (root / "lib").mkdir(parents=True)
        make_elf(root / "lib/ld.so.1", machine=8, flags=0x70001007, file_type=3)
        make_elf(root / "lib/libc.so", machine=8, flags=0x70001007, file_type=3)
        resolved_info, resolved = __import__("resolve").resolve_target(target, sysroot=root)
        self.assertEqual(resolved["resolution_status"], "execution-supported")
        self.assertEqual(resolved["id"], profile["id"])

        dyn_pie = make_elf(self.root / "mips-dynamic-pie", machine=8,
                           flags=0x70001007, file_type=3,
                           interp=b"/lib/ld.so.1\0", dynamic="needed")
        _, pie_profile = __import__("resolve").resolve_target(dyn_pie, sysroot=root)
        self.assertEqual(pie_profile["resolution_status"], "execution-supported")

        missing = self.root / "missing-runtime"
        missing.mkdir()
        _, absent = __import__("resolve").resolve_target(target, sysroot=missing)
        self.assertEqual(absent["resolution_status"], "recognized-not-executable")
        self.assertIn("interpreter", absent["resolution_reason"])

        wrong = self.root / "wrong-endian-runtime"
        (wrong / "lib").mkdir(parents=True)
        make_elf(wrong / "lib/ld.so.1", machine=8, encoding=1,
                 flags=0x70001007, file_type=3)
        make_elf(wrong / "lib/libc.so", machine=8, encoding=2,
                 flags=0x70001007, file_type=3)
        _, incompatible = __import__("resolve").resolve_target(target, sysroot=wrong)
        self.assertEqual(incompatible["resolution_status"], "recognized-not-executable")
        self.assertIn("library libc.so", incompatible["resolution_reason"])

        outside = self.root / "outside-libc"
        make_elf(outside, machine=8, flags=0x70001007, file_type=3)
        (root / "lib/libc.so").unlink()
        (root / "lib/libc.so").symlink_to(outside)
        _, escaped = __import__("resolve").resolve_target(target, sysroot=root)
        self.assertEqual(escaped["resolution_status"], "recognized-not-executable")
        self.assertIn("missing required library", escaped["resolution_reason"])

    def test_mips32be_mips16_dynamic_profile_validates_big_endian_sysroot(self) -> None:
        interpreter = b"/lib/ld-musl-mips-sf.so.1\0"
        target = make_elf(
            self.root / "mipsbe-dynamic-mips16", machine=8, encoding=2,
            flags=0x74001005, fp_code=3, mips_sizes=(1, 0, 0),
            mips_ases=0x00000400, interp=interpreter, dynamic="needed")
        root = self.root / "mipsbe-sysroot"
        (root / "lib").mkdir(parents=True)
        runtime_flags = 0x70001005
        make_elf(root / "lib/ld-musl-mips-sf.so.1", machine=8, encoding=2,
                 flags=runtime_flags, fp_code=3, mips_sizes=(1, 0, 0),
                 file_type=3, dynamic="empty")
        make_elf(root / "lib/libc.so", machine=8, encoding=2,
                 flags=runtime_flags, fp_code=3, mips_sizes=(1, 0, 0),
                 file_type=3, dynamic="empty")
        info, profile = __import__("resolve").resolve_target(target, sysroot=root)
        self.assertEqual(profile["id"], "mips32be-r2-o32-mips16-soft-dynamic")
        self.assertEqual(profile["resolution_status"], "execution-supported")

        wrong_endian = self.root / "mipsbe-wrong-endian-sysroot"
        (wrong_endian / "lib").mkdir(parents=True)
        make_elf(wrong_endian / "lib/ld-musl-mips-sf.so.1", machine=8, encoding=2,
                 flags=runtime_flags, fp_code=3, mips_sizes=(1, 0, 0),
                 file_type=3, dynamic="empty")
        make_elf(wrong_endian / "lib/libc.so", machine=8, encoding=1,
                 flags=runtime_flags, fp_code=3, mips_sizes=(1, 0, 0),
                 file_type=3, dynamic="empty")
        _, rejected = __import__("resolve").resolve_target(target, sysroot=wrong_endian)
        self.assertEqual(rejected["resolution_status"], "recognized-not-executable")
        self.assertIn("incompatible MIPS runtime library libc.so", rejected["resolution_reason"])

    def test_schema_three_manifest_binds_family_and_dynamic_capability(self) -> None:
        profiles = load_profiles()
        profile = next(p for p in profiles if p["id"] == "mips32le-r2-o32-dynamic")
        runner = self.afl / "afl-qemu-trace"
        family_profiles = [p for p in profiles if p.get("runner_family") == "mips32le"]
        manifest = {
            "schema_version": 3, "runner_family": "mips32le",
            "profile_ids": sorted(p["id"] for p in family_profiles),
            "profile_capabilities": {p["id"]:p["runner_manifest"] for p in family_profiles},
            "architecture":"mips", "elf_class":32, "endianness":"little",
            "qemu_cpu_target":"mipsel", "afl_commit":"c340a022e2546488c15f85593d0f37e30eeaab3a",
            "qemuafl_commit":"ef1cd9a8cb1522c918faab42805216f9a4054dda",
            "runner_file":"afl-qemu-trace",
            "runner_sha256":hashlib.sha256(runner.read_bytes()).hexdigest(),
        }
        manifest_path=self.afl / "saptang-architecture.json"
        manifest_path.write_text(json.dumps(manifest))
        fuzz._verify_runner_profile(self.afl, profile)
        for key,value in (("endianness","big"),("qemu_cpu_target","mips"),
                          ("afl_commit","wrong"),("qemuafl_commit","wrong"),
                          ("runner_sha256","0"*64),("runner_file","other")):
            bad=dict(manifest); bad[key]=value; manifest_path.write_text(json.dumps(bad))
            with self.subTest(field=key), self.assertRaises(ValueError):
                fuzz._verify_runner_profile(self.afl,profile)
        bad=dict(manifest); bad["profile_ids"]=["mips32le-r2-o32-static"]
        manifest_path.write_text(json.dumps(bad))
        with self.assertRaisesRegex(ValueError,"does not declare capability"):
            fuzz._verify_runner_profile(self.afl,profile)
        manifest_path.write_text(json.dumps(manifest))
        runner.write_text("tampered")
        with self.assertRaisesRegex(ValueError,"runner_sha256|SHA256"):
            fuzz._verify_runner_profile(self.afl,profile)

    def test_file_delivery_requires_exactly_one_placeholder(self) -> None:
        profile = next(p for p in load_profiles() if p["id"] == "mips32le-r2-o32-static")
        with self.assertRaisesRegex(ValueError, "exactly one"):
            fuzz.build_invocation(profile, self.afl, self.target, self.inputs, self.output, "file", [], 1, 1000, "none", [])
        command = fuzz.build_invocation(profile, self.afl, self.target, self.inputs, self.output, "file", ["-input", "@@"], 1, 1000, "none", [])
        self.assertEqual(command[-3:], [str(self.target), "-input", "@@"])
    def test_arm_dynamic_sysroot_and_runner_selection(self) -> None:
        arm = make_elf(self.root / "arm", machine=40, flags=0x05000000, interp=b"/lib/ld-uClibc.so.0\0")
        arm_afl = self.root / "afl-arm"
        arm_afl.mkdir()
        for name in ("afl-fuzz", "afl-qemu-trace"):
            path = arm_afl / name
            path.write_text("#!/bin/sh\nexit 0\n")
            path.chmod(0o755)
        sysroot = self.root / "sysroot"
        (sysroot / "lib").mkdir(parents=True)
        make_elf(sysroot / "lib/ld-uClibc.so.0", machine=40, flags=0x05000000, file_type=3)
        make_elf(sysroot / "lib/libc.so.0", machine=40, flags=0x05000000, file_type=3)
        command = ["--target", str(arm), "--input-dir", str(self.inputs), "--output-dir", str(self.root / "arm-out"), "--afl-path", str(arm_afl), "--sysroot", str(sysroot), "--dry-run"]
        stdout = io.StringIO()
        with contextlib.redirect_stdout(stdout):
            self.assertEqual(fuzz.main(command), 0)
        self.assertIn("profile: arm32le", stdout.getvalue())
        self.assertIn("qemu CPU target: arm", stdout.getvalue())
        self.assertIn(str(arm_afl / "afl-qemu-trace"), stdout.getvalue())
        self.assertIn(f"QEMU_LD_PREFIX={sysroot}", stdout.getvalue())
    def test_mips32be_r1_launcher_selects_big_endian_runner(self) -> None:
        target = make_elf(self.root / "mipsbe-r1-launch", machine=8, encoding=2,
                          flags=0x50001007, fp_code=3, mips_sizes=(1, 0, 0),
                          mips_isa_level=32, mips_isa_revision=1)
        profile = resolve_profile(identify_elf(target), load_profiles())
        self.assertEqual(profile["id"], "mips32be-r1-o32-static")
        self.assertEqual(profile["runner_family"], "mips32be")
        self.assertEqual(profile["runner_env"], "SAPTANG_AFL_PATH_MIPS32BE")
        self.assertEqual(profile["qemu_cpu_target"], "mips")
        runner = self.afl / "afl-qemu-trace"
        manifest = {
            "schema_version": 3, "runner_family": "mips32be",
            "profile_ids": [profile["id"]],
            "profile_capabilities": {profile["id"]: profile["runner_manifest"]},
            "architecture": "mips", "elf_class": 32, "endianness": "big",
            "qemu_cpu_target": "mips",
            "afl_commit": "c340a022e2546488c15f85593d0f37e30eeaab3a",
            "qemuafl_commit": "ef1cd9a8cb1522c918faab42805216f9a4054dda",
            "runner_file": "afl-qemu-trace",
            "runner_sha256": hashlib.sha256(runner.read_bytes()).hexdigest(),
        }
        (self.afl / "saptang-architecture.json").write_text(json.dumps(manifest))
        output = io.StringIO()
        args = ["--target", str(target), "--input-dir", str(self.inputs),
                "--output-dir", str(self.output), "--afl-path", str(self.afl),
                "--dry-run"]
        with contextlib.redirect_stdout(output):
            self.assertEqual(fuzz.main(args), 0)
        self.assertIn("profile: mips32be-r1-o32-static", output.getvalue())
        self.assertIn("qemu CPU target: mips", output.getvalue())
        self.assertIn(str(runner), output.getvalue())
        self.assertFalse(self.output.exists())

    def test_mipsbe_manifest_binds_endian_profile_runner_and_revisions(self) -> None:
        profile = next(p for p in load_profiles() if p["id"] == "mips32be-r2-o32-static")
        runner = self.afl / "afl-qemu-trace"
        digest = hashlib.sha256(runner.read_bytes()).hexdigest()
        manifest = {
            "schema_version": 2, "profile_id": profile["id"],
            "qemu_cpu_target": "mips", "afl_commit": "c340a022e2546488c15f85593d0f37e30eeaab3a",
            "qemuafl_commit": "ef1cd9a8cb1522c918faab42805216f9a4054dda",
            "runner_sha256": digest, **profile["runner_manifest"]}
        (self.afl / "saptang-architecture.json").write_text(json.dumps(manifest))
        fuzz._verify_runner_profile(self.afl, profile)
        for key, value in (("endianness", "little"), ("qemu_cpu_target", "mipsel"),
                           ("afl_commit", "wrong"), ("qemuafl_commit", "wrong"),
                           ("profile_id", "mips32le-r2-o32-static"),
                           ("runner_sha256", "0" * 64)):
            bad = dict(manifest)
            bad[key] = value
            (self.afl / "saptang-architecture.json").write_text(json.dumps(bad))
            with self.subTest(field=key), self.assertRaises(ValueError):
                fuzz._verify_runner_profile(self.afl, profile)
        (self.afl / "saptang-architecture.json").unlink()
        with self.assertRaisesRegex(ValueError, "manifest is required"):
            fuzz._verify_runner_profile(self.afl, profile)

    def test_mips16be_profile_reuses_only_its_pinned_mipsbe_runner(self) -> None:
        profiles = load_profiles()
        profile = json.loads(json.dumps(next(
            p for p in profiles if p["id"] == "mips32be-r2-o32-mips16-soft-dynamic")))
        compatible_id = profile["runner_manifest_compatibility"]["profile_id"]
        compatible = next(p for p in profiles if p["id"] == compatible_id)
        runner = self.afl / "afl-qemu-trace"
        digest = hashlib.sha256(runner.read_bytes()).hexdigest()
        profile["runner_manifest_compatibility"]["runner_sha256"] = digest
        manifest = {
            "schema_version": 3, "runner_family": "mips32be",
            "profile_ids": [compatible_id],
            "profile_capabilities": {compatible_id: compatible["runner_manifest"]},
            "architecture": "mips", "elf_class": 32, "endianness": "big",
            "qemu_cpu_target": "mips",
            "afl_commit": "c340a022e2546488c15f85593d0f37e30eeaab3a",
            "qemuafl_commit": "ef1cd9a8cb1522c918faab42805216f9a4054dda",
            "runner_file": "afl-qemu-trace", "runner_sha256": digest,
        }
        manifest_path = self.afl / "saptang-architecture.json"
        manifest_path.write_text(json.dumps(manifest))
        fuzz._verify_runner_profile(self.afl, profile)

        bad_profile = json.loads(json.dumps(profile))
        bad_profile["runner_manifest_compatibility"]["runner_sha256"] = "0" * 64
        with self.assertRaisesRegex(ValueError, "compatibility mismatch for runner_sha256"):
            fuzz._verify_runner_profile(self.afl, bad_profile)
        bad_manifest = dict(manifest)
        bad_manifest["profile_capabilities"] = {compatible_id: {"linking": ["dynamic"]}}
        manifest_path.write_text(json.dumps(bad_manifest))
        with self.assertRaisesRegex(ValueError, "compatibility capability mismatch"):
            fuzz._verify_runner_profile(self.afl, profile)

    def test_recognized_but_unvalidated_mipsbe_is_not_launchable(self) -> None:
        target = make_elf(self.root / "mipsbe-r6", machine=8, encoding=2,
                          flags=0x90001007, fp_code=3, mips_sizes=(1, 0, 0),
                          mips_isa_level=32, mips_isa_revision=6)
        info = identify_elf(target)
        profile = resolve_profile(info, load_profiles())
        self.assertEqual(profile["resolution_status"], "recognized-not-executable")
        with self.assertRaisesRegex(ValueError, "no validated execution capability"):
            fuzz._verify_runner_profile(self.afl, profile)

    def test_mips_runner_manifest_mismatch_fails(self) -> None:
        manifest = json.loads((self.afl / "saptang-architecture.json").read_text())
        manifest["profile_id"] = "arm32le"
        (self.afl / "saptang-architecture.json").write_text(json.dumps(manifest))
        with self.assertRaisesRegex(ValueError, "manifest mismatch"):
            fuzz._verify_runner_profile(self.afl, next(p for p in load_profiles() if p["id"] == "mips32le-r2-o32-static"))
    def test_mips_manifest_required_fields_revisions_and_hash(self) -> None:
        manifest_path = self.afl / "saptang-architecture.json"
        valid = json.loads(manifest_path.read_text())
        fuzz._verify_runner_profile(self.afl, next(p for p in load_profiles() if p["id"] == "mips32le-r2-o32-static"))
        for key, bad in (("afl_commit", "wrong"), ("qemuafl_commit", "wrong"),
                         ("qemu_cpu_target", "mips"), ("profile_id", "other")):
            changed = dict(valid)
            changed[key] = bad
            manifest_path.write_text(json.dumps(changed))
            with self.subTest(field=key), self.assertRaisesRegex(ValueError, "mismatch"):
                fuzz._verify_runner_profile(self.afl, next(p for p in load_profiles() if p["id"] == "mips32le-r2-o32-static"))
        changed = dict(valid)
        changed.pop("afl_commit")
        manifest_path.write_text(json.dumps(changed))
        with self.assertRaisesRegex(ValueError, "afl_commit"):
            fuzz._verify_runner_profile(self.afl, next(p for p in load_profiles() if p["id"] == "mips32le-r2-o32-static"))
        manifest_path.write_text("{bad")
        with self.assertRaisesRegex(ValueError, "invalid"):
            fuzz._verify_runner_profile(self.afl, next(p for p in load_profiles() if p["id"] == "mips32le-r2-o32-static"))
        manifest_path.write_text("[]")
        with self.assertRaisesRegex(ValueError, "JSON object"):
            fuzz._verify_runner_profile(self.afl, next(p for p in load_profiles() if p["id"] == "mips32le-r2-o32-static"))
        manifest_path.write_text(json.dumps(valid))
        runner = self.afl / "afl-qemu-trace"
        runner.write_text("tampered")
        with self.assertRaisesRegex(ValueError, "SHA256"):
            fuzz._verify_runner_profile(self.afl, next(p for p in load_profiles() if p["id"] == "mips32le-r2-o32-static"))
        runner.unlink()
        with self.assertRaisesRegex(ValueError, "runner is missing"):
            fuzz._verify_runner_profile(self.afl, next(p for p in load_profiles() if p["id"] == "mips32le-r2-o32-static"))

    def test_mips_manifest_missing_is_rejected_and_build_shape_passes(self) -> None:
        fuzz._verify_runner_profile(self.afl, next(p for p in load_profiles() if p["id"] == "mips32le-r2-o32-static"))
        (self.afl / "saptang-architecture.json").unlink()
        with self.assertRaisesRegex(ValueError, "manifest is required"):
            fuzz._verify_runner_profile(self.afl, next(p for p in load_profiles() if p["id"] == "mips32le-r2-o32-static"))

    def test_arm_runtime_rejects_empty_missing_incompatible_and_escape(self) -> None:
        profile = load_profiles()[0]
        target = make_elf(self.root / "arm-runtime-target", machine=40, flags=0x05000000,
                          interp=b"/lib/ld-uClibc.so.0\0")
        info = identify_elf(target)
        empty = self.root / "empty-root"
        empty.mkdir()
        with self.assertRaisesRegex(ValueError, "missing or inaccessible"):
            fuzz._validate_arm_runtime(info, profile, empty)
        libdir = empty / "lib"
        libdir.mkdir()
        with self.assertRaisesRegex(ValueError, "missing or inaccessible"):
            fuzz._validate_arm_runtime(info, profile, empty)
        make_elf(libdir / "ld-uClibc.so.0", machine=62, elf_class=64)
        make_elf(libdir / "libc.so.0", machine=40, flags=0x05000000, file_type=3)
        with self.assertRaisesRegex(ValueError, "incompatible ARM"):
            fuzz._validate_arm_runtime(info, profile, empty)
        make_elf(libdir / "ld-uClibc.so.0", machine=40, flags=0x05000000, file_type=3)
        self.assertEqual(fuzz._validate_arm_runtime(info, profile, empty), empty.resolve())
        (libdir / "ld-uClibc.so.0").unlink()
        outside = self.root / "outside-loader"
        make_elf(outside, machine=40, flags=0x05000000)
        (libdir / "ld-uClibc.so.0").symlink_to(outside)
        with self.assertRaisesRegex(ValueError, "escapes"):
            fuzz._validate_arm_runtime(info, profile, empty)

    def test_arm_runtime_rejects_wrong_abi_and_malformed_interpreter(self) -> None:
        profile = load_profiles()[0]
        root = self.root / "runtime"
        (root / "lib").mkdir(parents=True)
        make_elf(root / "lib/ld-uClibc.so.0", machine=40, flags=0x06000000, file_type=3)
        make_elf(root / "lib/libc.so.0", machine=40, flags=0x05000000, file_type=3)
        target = make_elf(self.root / "arm-runtime", machine=40, flags=0x05000000,
                          interp=b"/lib/ld-uClibc.so.0\0")
        with self.assertRaisesRegex(ValueError, "incompatible ARM"):
            fuzz._validate_arm_runtime(identify_elf(target), profile, root)
        bad = self.root / "bad-loader"
        bad.write_bytes(b"not ELF")
        (root / "lib/ld-uClibc.so.0").write_bytes(bad.read_bytes())
        with self.assertRaises(ElfError):
            fuzz._validate_arm_runtime(identify_elf(target), profile, root)

    def test_arm_runtime_rejects_wrong_class_endian_and_unsafe_interp(self) -> None:
        profile = load_profiles()[0]
        root = self.root / "runtime-variants"
        libdir = root / "lib"
        libdir.mkdir(parents=True)
        make_elf(libdir / "libc.so.0", machine=40, flags=0x05000000, file_type=3)
        target = make_elf(self.root / "arm-valid-target", machine=40, flags=0x05000000,
                          interp=b"/lib/ld-uClibc.so.0\0")
        info = identify_elf(target)
        loader_path = libdir / "ld-uClibc.so.0"
        for name, kwargs in (("arm64", {"machine": 40, "elf_class": 64, "flags": 0x05000000}),
                             ("armbe", {"machine": 40, "encoding": 2, "flags": 0x05000000})):
            make_elf(loader_path, **kwargs)
            with self.subTest(name=name), self.assertRaisesRegex(ValueError, "incompatible ARM"):
                fuzz._validate_arm_runtime(info, profile, root)
        unsafe = make_elf(self.root / "unsafe-interp", machine=40, flags=0x05000000,
                          interp=b"/lib/../etc/ld-uClibc.so.0\0")
        with self.assertRaisesRegex(ElfError, "unsafe"):
            identify_elf(unsafe)

    def test_arm_runtime_rejects_invalid_libc_elf_data(self) -> None:
        profile = load_profiles()[0]
        target = make_elf(self.root / "arm-libc-target", machine=40, flags=0x05000000,
                          interp=b"/lib/ld-uClibc.so.0\0")
        info = identify_elf(target)
        root = self.root / "libc-invalid"
        libdir = root / "lib"
        libdir.mkdir(parents=True)
        make_elf(libdir / "ld-uClibc.so.0", machine=40, flags=0x05000000, file_type=3)

        libc = libdir / "libc.so.0"
        libc.write_text("not an ELF libc")
        with self.assertRaises(ElfError):
            fuzz._validate_arm_runtime(info, profile, root)
        libc.write_bytes(b"\x7fELF\x01")
        with self.assertRaisesRegex(ElfError, "truncated|not an ELF"):
            fuzz._validate_arm_runtime(info, profile, root)

    def test_arm_runtime_rejects_incompatible_libc_architecture_and_abi(self) -> None:
        profile = load_profiles()[0]
        target = make_elf(self.root / "arm-libc-target2", machine=40, flags=0x05000000,
                          interp=b"/lib/ld-uClibc.so.0\0")
        info = identify_elf(target)
        root = self.root / "libc-variants"
        libdir = root / "lib"
        libdir.mkdir(parents=True)
        make_elf(libdir / "ld-uClibc.so.0", machine=40, flags=0x05000000, file_type=3)
        libc = libdir / "libc.so.0"
        variants = (
            ("wrong-machine", {"machine": 62, "elf_class": 32, "file_type": 3}),
            ("wrong-class", {"machine": 40, "elf_class": 64, "flags": 0x05000000, "file_type": 3}),
            ("wrong-endian", {"machine": 40, "encoding": 2, "flags": 0x05000000, "file_type": 3}),
            ("wrong-eabi", {"machine": 40, "flags": 0x06000000, "file_type": 3}),
        )
        for name, kwargs in variants:
            with self.subTest(name=name):
                make_elf(libc, **kwargs)
                with self.assertRaisesRegex(ValueError, "incompatible ARM runtime prerequisite"):
                    fuzz._validate_arm_runtime(info, profile, root)

    def test_arm_runtime_rejects_wrong_elf_types_for_loader_and_libc(self) -> None:
        profile = load_profiles()[0]
        target = make_elf(self.root / "arm-types-target", machine=40, flags=0x05000000,
                          interp=b"/lib/ld-uClibc.so.0\0")
        info = identify_elf(target)
        root = self.root / "runtime-types"
        libdir = root / "lib"
        libdir.mkdir(parents=True)
        loader = libdir / "ld-uClibc.so.0"
        libc = libdir / "libc.so.0"
        make_elf(loader, machine=40, flags=0x05000000, file_type=2)
        make_elf(libc, machine=40, flags=0x05000000, file_type=3)
        with self.assertRaisesRegex(ValueError, "interpreter ELF type 2"):
            fuzz._validate_arm_runtime(info, profile, root)

        make_elf(loader, machine=40, flags=0x05000000, file_type=3)
        make_elf(libc, machine=40, flags=0x05000000, file_type=2)
        with self.assertRaisesRegex(ValueError, "prerequisite lib/libc.so.0 ELF type 2"):
            fuzz._validate_arm_runtime(info, profile, root)

    def test_arm_runtime_rejects_missing_directories_and_symlink_escapes(self) -> None:
        profile = load_profiles()[0]
        target = make_elf(self.root / "arm-path-target", machine=40, flags=0x05000000,
                          interp=b"/lib/ld-uClibc.so.0\0")
        info = identify_elf(target)
        root = self.root / "runtime-paths"
        libdir = root / "lib"
        libdir.mkdir(parents=True)
        with self.assertRaisesRegex(ValueError, "interpreter is missing"):
            fuzz._validate_arm_runtime(info, profile, root)

        (libdir / "ld-uClibc.so.0").mkdir()
        with self.assertRaisesRegex(ValueError, "interpreter is not a regular file"):
            fuzz._validate_arm_runtime(info, profile, root)
        (libdir / "ld-uClibc.so.0").rmdir()
        make_elf(libdir / "ld-uClibc.so.0", machine=40, flags=0x05000000, file_type=3)
        with self.assertRaisesRegex(ValueError, "prerequisite lib/libc.so.0 is missing"):
            fuzz._validate_arm_runtime(info, profile, root)

        (libdir / "libc.so.0").mkdir()
        with self.assertRaisesRegex(ValueError, "prerequisite lib/libc.so.0 is not a regular file"):
            fuzz._validate_arm_runtime(info, profile, root)

        (libdir / "libc.so.0").rmdir()
        outside = self.root / "outside-libc.so.0"
        make_elf(outside, machine=40, flags=0x05000000, file_type=3)
        (libdir / "libc.so.0").symlink_to(outside)
        with self.assertRaisesRegex(ValueError, "prerequisite lib/libc.so.0 escapes"):
            fuzz._validate_arm_runtime(info, profile, root)

    def test_arm_runtime_accepts_valid_in_sysroot_component_symlinks(self) -> None:
        profile = load_profiles()[0]
        target = make_elf(self.root / "arm-symlink-target", machine=40, flags=0x05000000,
                          interp=b"/lib/ld-uClibc.so.0\0")
        info = identify_elf(target)
        root = self.root / "runtime-symlinks"
        (root / "lib").mkdir(parents=True)
        (root / "real").mkdir()
        make_elf(root / "real/loader", machine=40, flags=0x05000000, file_type=3)
        make_elf(root / "real/libc", machine=40, flags=0x05000000, file_type=3)
        (root / "lib/ld-uClibc.so.0").symlink_to(root / "real/loader")
        (root / "lib/libc.so.0").symlink_to(root / "real/libc")
        self.assertEqual(fuzz._validate_arm_runtime(info, profile, root), root.resolve())

    def test_static_arm_does_not_require_sysroot(self) -> None:
        profile = load_profiles()[0]
        static = identify_elf(make_elf(self.root / "arm-static", machine=40, flags=0x05000000))
        self.assertIsNone(fuzz._validate_arm_runtime(static, profile, None))

    def test_reserved_runtime_override_fails(self) -> None:
        with self.assertRaisesRegex(ValueError, "reserved"):
            fuzz._parse_env(["QEMU_LD_PREFIX=/tmp/guest"])

if __name__ == "__main__":
    unittest.main()

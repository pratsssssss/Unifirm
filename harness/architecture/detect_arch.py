#!/usr/bin/env python3
"""Architecture stage of run.sh: ELF inventory of the extracted root file system -> the image's CPU architecture,
ABI, runtime (QEMU user binary, AFL++ QEMU runner) and the pipeline stages that can run on it.

    detect_arch.py <rootfs> <arch.env> <arch.json>

The image's architecture is the ELF identity of bin/busybox (fallback: the most common executable ELF identity).
Profiles come from profiles.json via resolve.py, with the image itself as the runtime sysroot. The AFL++ runner
of a MIPS family must carry a saptang-architecture.json manifest whose family, endianness, QEMU CPU target,
pinned commits and runner SHA256 match (checked here, and again by fuzz.py before each campaign).

arch.env (sourced by run.sh):
  ARCH_FAMILY arm32le|mips32le|mips32be|<other>   ARCH_MACHINE ARCH_CLASS ARCH_ENDIAN ARCH_ABI ARCH_ISA ARCH_FLOAT
  ARCH_MIPS16 yes|no|n/a   ARCH_PROFILE ARCH_RESOLUTION   QEMU_USER   ARCH_AFL ARCH_AFL_STATUS
  ARCH_SUPPORTED 1|0   ARCH_UNSUPPORTED "<stage> ..."   ARCH_REASON_<stage> "<why>"   ARCH_TARGETS "<adapter>:<path> ..."
Exit 0 = supported family (the run goes on); 3 = unsupported CPU or nothing this pipeline can fuzz (reason printed).
"""
from __future__ import annotations
from collections import Counter
import hashlib
import json
import os
from pathlib import Path
import shlex
import shutil
import sys
from typing import Any

sys.dont_write_bytecode = True
HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
from elf import ElfError, identify_elf  # noqa: E402
from resolve import ProfileError, resolve_target  # noqa: E402
import stages  # noqa: E402
import targets  # noqa: E402

AFL_COMMIT = "c340a022e2546488c15f85593d0f37e30eeaab3a"
MIPS16_EFLAGS_ASE = 0x04000000      # EF_MIPS_ARCH_ASE_M16
MIPS16_ABIFLAGS_ASE = 0x00000400    # AFL_ASE_MIPS16


def family_of(info: Any) -> str:
    if info.machine_name in ("arm", "mips") and info.elf_class == 32:
        return f"{info.machine_name}32{'le' if info.endianness == 'little' else 'be'}"
    return f"{info.machine_name}{info.elf_class}{'le' if info.endianness == 'little' else 'be'}"


def mips16_of(info: Any) -> str:
    if info.machine_name != "mips":
        return "n/a"
    return "yes" if ((info.mips_eflags_ase or 0) & MIPS16_EFLAGS_ASE or
                     (info.mips_ases or 0) & MIPS16_ABIFLAGS_ASE) else "no"


def inventory(rootfs: Path) -> tuple[dict[str, Any], list[dict[str, Any]]]:
    """multi-arch a9ad403 firmware.py _inventory, unchanged: every executable ELF with its resolved profile."""
    rows: list[dict[str, Any]] = []
    all_elfs = executable_elfs = recognized = supported = 0
    profile_counts: dict[str, int] = {}
    for current, dirs, files in os.walk(rootfs, followlinks=False):
        dirs[:] = [name for name in dirs if not (Path(current) / name).is_symlink()]
        for name in files:
            path = Path(current) / name
            if path.is_symlink() or not path.is_file():
                continue
            try:
                info = identify_elf(path)
            except (ElfError, OSError):
                continue
            all_elfs += 1
            if not path.stat().st_mode & 0o111:
                continue
            executable_elfs += 1
            profile = None
            try:
                info, profile = resolve_target(path, sysroot=rootfs)
                status = profile.get("resolution_status", "recognized-not-executable")
                profile_id = profile.get("id")
                reason = profile.get("resolution_reason")
                recognized += 1
                supported += status == "execution-supported"
                profile_counts[profile_id] = profile_counts.get(profile_id, 0) + 1
            except ProfileError as exc:
                status, profile_id, reason = "unsupported", None, str(exc)
            rows.append({
                "path": str(path.relative_to(rootfs)), "class": info.elf_class,
                "endianness": info.endianness, "machine": info.machine_name,
                "type": info.file_type, "abi": info.abi, "isa": info.isa,
                "float_abi": info.float_abi, "mips_eflags_ase": info.mips_eflags_ase,
                "mips_isa_ext": info.mips_isa_ext, "mips_ases": info.mips_ases,
                "interpreter": info.interpreter, "profile": profile_id,
                "runner_env": profile.get("runner_env") if profile else None,
                "resolution": status, "reason": reason,
            })
    return ({
        "elf_file_count": all_elfs, "executable_elf_count": executable_elfs,
        "recognized_count": recognized, "execution_supported_count": supported,
        "profile_counts": profile_counts, "executables": rows,
    }, rows)


def _primary(rootfs: Path, rows: list[dict[str, Any]]) -> tuple[Path | None, str]:
    bb = rootfs / "bin/busybox"
    if bb.is_symlink():
        target = os.readlink(bb)
        bb = (rootfs / target.lstrip("/")) if target.startswith("/") else (bb.parent / target)
    if bb.is_file():
        try:
            identify_elf(bb)
            return bb, "bin/busybox"
        except (ElfError, OSError):
            pass
    if not rows:
        return None, "no executable ELF in the root file system"
    key = Counter((r["machine"], r["class"], r["endianness"]) for r in rows).most_common(1)[0][0]
    row = next(r for r in rows if (r["machine"], r["class"], r["endianness"]) == key)
    return rootfs / row["path"], f"most common executable ELF identity ({row['path']})"


def check_runner(afl: Path, family: str) -> str:
    """'ok' or 'missing: ...' / 'mismatch: ...'. arm32le: the image's /afl (ARM build, no manifest, as before)."""
    if not (afl / "afl-fuzz").is_file() or not (afl / "afl-qemu-trace").is_file():
        return f"missing: no afl-fuzz/afl-qemu-trace in {afl}"
    if family == "arm32le":
        return "ok"
    manifest = afl / "saptang-architecture.json"
    if not manifest.is_file():
        return f"missing: {manifest} (build it with harness/architecture/build-afl-qemu.sh {family} {afl})"
    try:
        m = json.loads(manifest.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        return f"mismatch: unreadable manifest {manifest}: {exc}"
    cpu = stages.FAMILIES[family][0].replace("qemu-", "").replace("-static", "")
    want = {"schema_version": 3, "runner_family": family, "architecture": "mips", "elf_class": 32,
            "endianness": "little" if family.endswith("le") else "big", "qemu_cpu_target": cpu,
            "afl_commit": AFL_COMMIT, "runner_file": "afl-qemu-trace"}
    for k, v in want.items():
        if m.get(k) != v:
            return f"mismatch: manifest {k}={m.get(k)!r}, expected {v!r}"
    digest = hashlib.sha256((afl / "afl-qemu-trace").read_bytes()).hexdigest()
    if m.get("runner_sha256") != digest:
        return "mismatch: afl-qemu-trace SHA256 differs from its manifest"
    return "ok"


def detect(rootfs: Path) -> dict[str, Any]:
    inv, rows = inventory(rootfs)
    primary, how = _primary(rootfs, rows)
    result: dict[str, Any] = {"rootfs": str(rootfs), "primary_elf": str(primary) if primary else None,
                              "primary_from": how, "inventory": {k: v for k, v in inv.items() if k != "executables"},
                              "executables": rows}
    if primary is None:
        result.update(family="none", supported=False, reason=how)
        return result
    info = identify_elf(primary)
    try:
        info, prof = resolve_target(primary, sysroot=rootfs)
        profile, resolution = prof.get("id"), prof.get("resolution_status")
        res_reason = prof.get("resolution_reason")
    except ProfileError as exc:
        profile, resolution, res_reason = None, "unsupported", str(exc)
    fam = family_of(info)
    result.update(family=fam, machine=info.machine_name, elf_class=info.elf_class, endianness=info.endianness,
                  abi=info.abi, isa=info.isa, float_abi=info.float_abi, mips16=mips16_of(info),
                  interpreter=info.interpreter, profile=profile, resolution=resolution,
                  resolution_reason=res_reason)
    other = Counter(r["machine"] + str(r["class"]) + r["endianness"][0] for r in rows)
    result["elf_identities"] = dict(other)
    if fam not in stages.FAMILIES:
        result.update(supported=False, reason=f"CPU family {fam} has no execution profile in this pipeline "
                                              f"(supported: {', '.join(stages.FAMILIES)})")
        return result
    qemu, default_afl, env = stages.FAMILIES[fam]
    afl = Path(os.environ.get(env, default_afl)) if env else Path(default_afl)
    result.update(qemu_user=shutil.which(qemu) or qemu, qemu_user_found=bool(shutil.which(qemu)),
                  afl=str(afl), afl_status=check_runner(afl, fam), afl_env=env,
                  unsupported_stages=stages.unsupported(fam), network_supported=fam in stages.NETWORK_FAMILIES)
    chosen, skipped = targets.discover(rootfs, {"family": fam, "profile": profile})
    result.update(local_targets=chosen, local_targets_skipped=skipped)
    net, net_skipped = [], []
    if fam in stages.NETSVC_FAMILIES:          # network-service targets exist for MIPS only; ARM output unchanged
        net, net_skipped = targets.discover(rootfs, {"family": fam, "profile": profile}, "network")
        result.update(network_targets=net, network_targets_skipped=net_skipped)
    if not result["network_supported"] and not chosen and not net:
        result.update(supported=False, reason=(
            f"{fam} image: the web-server engine is ARM32-only and no local-input adapter matched "
            f"({'; '.join(s['adapter'] + ': ' + s['reason'] for s in skipped) or 'no adapter binary present'}); "
            f"no network-service target matched either "
            f"({'; '.join(s['adapter'] + ': ' + s['reason'] for s in net_skipped) or 'no daemon binary present'})"))
        return result
    result.update(supported=True, reason="")
    return result


def write_env(result: dict[str, Any], path: Path) -> None:
    unsup = result.get("unsupported_stages", {})
    kv = {
        "ARCH_FAMILY": result.get("family", "none"), "ARCH_MACHINE": result.get("machine", ""),
        "ARCH_CLASS": str(result.get("elf_class", "")), "ARCH_ENDIAN": result.get("endianness", ""),
        "ARCH_ABI": result.get("abi") or "", "ARCH_ISA": result.get("isa") or "",
        "ARCH_FLOAT": result.get("float_abi") or "", "ARCH_MIPS16": result.get("mips16", "n/a"),
        "ARCH_PROFILE": result.get("profile") or "", "ARCH_RESOLUTION": result.get("resolution") or "",
        "QEMU_USER": result.get("qemu_user", ""), "ARCH_AFL": result.get("afl", ""),
        "ARCH_AFL_STATUS": result.get("afl_status", ""),
        "ARCH_SUPPORTED": "1" if result.get("supported") else "0", "ARCH_REASON": result.get("reason", ""),
        "ARCH_UNSUPPORTED": " ".join(unsup),
        "ARCH_TARGETS": " ".join(f"{t['adapter']}:{t['path']}" for t in result.get("local_targets", [])),
    }
    if "network_targets" in result:            # MIPS images only (ARM arch.env stays as before)
        kv["ARCH_NET_TARGETS"] = " ".join(f"{t['adapter']}:{t['path']}" for t in result["network_targets"])
    kv.update({f"ARCH_REASON_{s}": r for s, r in unsup.items()})
    path.write_text("".join(f"{k}={shlex.quote(v)}\n" for k, v in kv.items()), encoding="utf-8")


def main(argv: list[str]) -> int:
    if len(argv) != 3:
        print(__doc__, file=sys.stderr)
        return 2
    rootfs = Path(argv[0]).resolve()
    result = detect(rootfs)
    Path(argv[2]).write_text(json.dumps(result, indent=2, default=str) + "\n", encoding="utf-8")
    write_env(result, Path(argv[1]))
    print(f"arch: {result.get('family')} ({result.get('machine')}, {result.get('elf_class')}-bit, "
          f"{result.get('endianness')}-endian, ABI {result.get('abi')}, ISA {result.get('isa')}, "
          f"float {result.get('float_abi')}, MIPS16 {result.get('mips16', 'n/a')}) from {result.get('primary_from')}")
    print(f"arch: profile {result.get('profile')} ({result.get('resolution')}); ELF identities in the image: "
          f"{result.get('elf_identities', {})}")
    if result.get("family") in stages.FAMILIES:
        print(f"arch: runtime {result.get('qemu_user')} (found: {'yes' if result.get('qemu_user_found') else 'NO'}), "
              f"AFL++ QEMU runner {result.get('afl')}: {result.get('afl_status')}")
        for s, r in result.get("unsupported_stages", {}).items():
            print(f"arch: stage {s}: UNSUPPORTED on {result['family']}: {r}")
        for t in result.get("local_targets", []):
            print(f"arch: local-input target {t['adapter']}: /{t['path']} ({t['profile']})")
        for s in result.get("local_targets_skipped", []):
            print(f"arch: local-input candidate {s['adapter']} /{s['path']} not used: {s['reason']}")
        for t in result.get("network_targets", []):
            print(f"arch: network-service target {t['adapter']}: /{t['path']} ({t['profile']})")
        for s in result.get("network_targets_skipped", []):
            print(f"arch: network-service candidate {s['adapter']} /{s['path']} not used: {s['reason']}")
    if not result.get("supported"):
        print(f"UNSUPPORTED FIRMWARE: {result.get('reason')}", file=sys.stderr)
        return 3
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))

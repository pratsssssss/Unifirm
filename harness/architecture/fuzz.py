#!/usr/bin/env python3
"""Launch an AFL++ QEMU campaign using an explicit supported ELF profile."""
from __future__ import annotations
import argparse
import json
import hashlib
import os
from pathlib import Path
import shlex
import subprocess
import sys
from typing import Sequence
sys.dont_write_bytecode = True
try:
    from .resolve import ProfileError, load_profiles, resolve_profile, resolve_target
    from .elf import ElfError, identify_elf
    from .runtime import validate_runtime
except ImportError:
    from resolve import ProfileError, load_profiles, resolve_profile, resolve_target
    from elf import ElfError, identify_elf
    from runtime import validate_runtime

RESERVED_ENV = {"AFL_PATH", "QEMU_LD_PREFIX"}

def build_invocation(profile: dict, afl_path: Path, target: Path, input_dir: Path, output_dir: Path, input_mode: str, target_args: Sequence[str], duration: int | None, timeout_ms: int, memory: str, afl_args: Sequence[str]) -> list[str]:
    if input_mode == "file" and sum(arg.count("@@") for arg in target_args) != 1:
        raise ValueError("file input mode requires exactly one @@ placeholder in --target-arg")
    if input_mode == "stdin" and any("@@" in arg for arg in target_args):
        raise ValueError("stdin input mode cannot use @@ in --target-arg")
    command = [str(afl_path / "afl-fuzz"), "-Q", "-i", str(input_dir), "-o", str(output_dir), "-m", memory, "-t", str(timeout_ms)]
    if duration is not None:
        command.extend(["-V", str(duration)])
    command.extend(afl_args)
    command.extend(["--", str(target), *target_args])
    return command

def _parse_env(items: Sequence[str]) -> dict[str, str]:
    parsed = {}
    for item in items:
        if "=" not in item:
            raise ValueError(f"--env must be KEY=VALUE: {item}")
        key, value = item.split("=", 1)
        if not key or key in RESERVED_ENV:
            raise ValueError(f"--env cannot set reserved or empty key {key!r}")
        parsed[key] = value
    return parsed

def _verify_runner_profile(afl_path: Path, profile: dict) -> None:
    if profile.get("recognition_only") or profile.get("resolution_status") == "recognized-not-executable":
        raise ValueError(f"target configuration has no validated execution capability: {profile['id']}")
    manifest = afl_path / "saptang-architecture.json"
    if profile["id"] == "arm32le" and not manifest.is_file():
        return  # The protected pre-existing ARM runner intentionally predates manifests.
    if not manifest.is_file():
        raise ValueError(f"architecture manifest is required for runner {afl_path}: {manifest}")
    try:
        built = json.loads(manifest.read_text(encoding="utf-8"))
        if not isinstance(built, dict):
            raise ValueError("runner manifest must be a JSON object")
    except (OSError, json.JSONDecodeError) as exc:
        raise ValueError(f"invalid AFL++ runner manifest {manifest}: {exc}") from exc
    runner = afl_path / "afl-qemu-trace"
    if profile["id"].startswith("mips32"):
        if not runner.is_file() or not os.access(runner, os.X_OK):
            raise ValueError(f"MIPS AFL++ runner is missing or not executable: {runner}")
        digest = hashlib.sha256(runner.read_bytes()).hexdigest()
        if built.get("schema_version") == 3:
            expected = {
                "runner_family": profile.get("runner_family"),
                "architecture": "mips",
                "elf_class": 32,
                "endianness": profile["elf"]["endianness"],
                "qemu_cpu_target": profile["qemu_cpu_target"],
                "afl_commit": "c340a022e2546488c15f85593d0f37e30eeaab3a",
                "qemuafl_commit": "ef1cd9a8cb1522c918faab42805216f9a4054dda",
                "runner_file": "afl-qemu-trace",
                "runner_sha256": digest,
            }
            for key, value in expected.items():
                if built.get(key) != value:
                    raise ValueError(f"runner manifest mismatch for {key}: expected {value!r}, got {built.get(key)!r}")
            if profile["id"] not in built.get("profile_ids", []):
                compatibility = profile.get("runner_manifest_compatibility")
                if not compatibility:
                    raise ValueError(f"runner manifest does not declare capability {profile['id']}")
                manifest_profile_id = compatibility.get("profile_id")
                compatible_profiles = [p for p in load_profiles()
                                       if p.get("id") == manifest_profile_id and
                                       not p.get("recognition_only")]
                if len(compatible_profiles) != 1 or manifest_profile_id not in built.get("profile_ids", []):
                    raise ValueError("runner manifest is missing the declared compatibility profile")
                compatible = compatible_profiles[0]
                if (compatible.get("runner_family") != profile.get("runner_family") or
                        compatible.get("qemu_cpu_target") != profile.get("qemu_cpu_target") or
                        compatible.get("elf", {}).get("endianness") != profile.get("elf", {}).get("endianness")):
                    raise ValueError("runner compatibility profile differs in family, CPU target, or endianness")
                capability = built.get("profile_capabilities", {}).get(manifest_profile_id)
                if capability != compatible.get("runner_manifest"):
                    raise ValueError(f"runner manifest compatibility capability mismatch for {manifest_profile_id}")
                for key in ("runner_sha256", "afl_commit", "qemuafl_commit", "qemu_cpu_target"):
                    expected_compatibility = compatibility.get(key)
                    actual_compatibility = digest if key == "runner_sha256" else built.get(key)
                    if not expected_compatibility or actual_compatibility != expected_compatibility:
                        raise ValueError(f"runner manifest compatibility mismatch for {key}")
                return
            capability = built.get("profile_capabilities", {}).get(profile["id"])
            if capability != profile.get("runner_manifest"):
                raise ValueError(f"runner manifest capability mismatch for {profile['id']}")
            return
        # Legacy artifacts remain usable only for their exact previously validated static profile.
        if profile["id"] == "mips32le-r2-o32-static":
            expected = {"profile_id":profile["id"],"qemu_cpu_target":"mipsel",
                        "afl_commit":"c340a022e2546488c15f85593d0f37e30eeaab3a",
                        "qemuafl_commit":"ef1cd9a8cb"}
        elif profile["id"] == "mips32be-r2-o32-static":
            expected = {"profile_id":profile["id"],"qemu_cpu_target":"mips",
                        "afl_commit":"c340a022e2546488c15f85593d0f37e30eeaab3a",
                        "qemuafl_commit":"ef1cd9a8cb1522c918faab42805216f9a4054dda",
                        **profile.get("runner_manifest", {})}
            if built.get("schema_version") != 2:
                raise ValueError("legacy MIPSBE manifest requires schema_version 2")
        else:
            raise ValueError("dynamic or expanded MIPS capabilities require a schema_version 3 runner manifest")
        for key, value in expected.items():
            if built.get(key) != value:
                raise ValueError(f"runner manifest mismatch for {key}: expected {value!r}, got {built.get(key)!r}")
        if built.get("runner_sha256") != digest:
            raise ValueError("MIPS AFL++ runner SHA256 does not match its manifest")
        return
    for key, value in {"profile_id":profile["id"],"qemu_cpu_target":profile["qemu_cpu_target"]}.items():
        if built.get(key) != value:
            raise ValueError(f"runner manifest mismatch for {key}: expected {value!r}, got {built.get(key)!r}")

def _validate_arm_runtime(info, profile: dict, sysroot: Path | None) -> Path | None:
    try:
        from .runtime import validate_runtime
    except ImportError:
        from runtime import validate_runtime
    return validate_runtime(info, profile, sysroot)

def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--target", required=True, type=Path)
    parser.add_argument("--input-dir", required=True, type=Path)
    parser.add_argument("--output-dir", required=True, type=Path)
    parser.add_argument("--input-mode", choices=("stdin", "file"), default="stdin")
    parser.add_argument("--afl-path", type=Path, help="AFL++ directory; defaults to the profile environment variable")
    parser.add_argument("--sysroot", type=Path, help="guest root used as QEMU_LD_PREFIX for dynamic targets")
    parser.add_argument("--duration", type=int, default=60)
    parser.add_argument("--timeout-ms", type=int, default=2000)
    parser.add_argument("--memory", default="none")
    parser.add_argument("--target-arg", action="append", default=[])
    parser.add_argument("--afl-arg", action="append", default=[])
    parser.add_argument("--env", action="append", default=[], metavar="KEY=VALUE")
    parser.add_argument("--cwd", type=Path)
    parser.add_argument("--dry-run", action="store_true")
    args = parser.parse_args(argv)
    try:
        preliminary = identify_elf(args.target)
        sysroot = args.sysroot
        if preliminary.interpreter is not None or preliminary.has_dynamic_metadata:
            if sysroot is None:
                candidate_profile = resolve_profile(preliminary, load_profiles())
                prefix = candidate_profile.get("runtime", {}).get("prefix_env")
                if not prefix and preliminary.machine_name == "arm":
                    prefix = "SAPTANG_ARM32_SYSROOT"
                elif not prefix and preliminary.machine_name == "mips":
                    prefix = ("SAPTANG_MIPS32BE_SYSROOT" if preliminary.endianness == "big"
                              else "SAPTANG_MIPS32LE_SYSROOT")
                configured_prefix = os.environ.get(prefix) if prefix else None
                sysroot = Path(configured_prefix) if configured_prefix else None
        info, profile = resolve_target(args.target, sysroot=sysroot)
        if profile.get("resolution_status") != "execution-supported":
            raise ValueError(f"target is not executable with the available validated runtime: {profile.get('resolution_reason', profile['id'])}")
        configured_runner = os.environ.get(profile["runner_env"])
        afl_path = args.afl_path or (Path(configured_runner) if configured_runner else None)
        if afl_path is None:
            raise ValueError(f"set --afl-path or {profile['runner_env']} for profile {profile['id']}")
        afl_path = afl_path.resolve()
        _verify_runner_profile(afl_path, profile)
        runner, fuzzer = afl_path / "afl-qemu-trace", afl_path / "afl-fuzz"
        input_dir, output_dir, target = args.input_dir.resolve(), args.output_dir.resolve(), args.target.resolve()
        for executable in (runner, fuzzer):
            if not executable.is_file() or not os.access(executable, os.X_OK):
                raise ValueError(f"AFL++ executable is missing or not executable: {executable}")
        if not input_dir.is_dir() or not any(input_dir.iterdir()):
            raise ValueError(f"input directory is missing or empty: {input_dir}")
        if output_dir.exists():
            raise ValueError(f"output directory already exists; refusing to overwrite: {output_dir}")
        if args.duration <= 0 or args.timeout_ms <= 0:
            raise ValueError("duration and timeout must be positive")
        runtime = profile.get("runtime", {})
        env = os.environ.copy()
        env.update(_parse_env(args.env))
        env["AFL_PATH"] = str(afl_path)
        env.setdefault("AFL_SKIP_CPUFREQ", "1")
        if info.interpreter is not None or info.has_dynamic_metadata:
            validated_sysroot = validate_runtime(info, profile, sysroot)
            if validated_sysroot is not None:
                env["QEMU_LD_PREFIX"] = str(validated_sysroot)
        else:
            validate_runtime(info, profile, sysroot)
            env.pop("QEMU_LD_PREFIX", None)
        command = build_invocation(profile, afl_path, target, input_dir, output_dir, args.input_mode, args.target_arg, args.duration, args.timeout_ms, args.memory, args.afl_arg)
        if args.dry_run:
            print("profile:", profile["id"])
            print("runner:", runner)
            print("qemu CPU target:", profile["qemu_cpu_target"])
            print("command:", shlex.join(command))
            print("runtime env:", " ".join(f"{key}={env[key]}" for key in ("AFL_PATH", "QEMU_LD_PREFIX") if key in env))
            return 0
        subprocess.run(command, env=env, cwd=args.cwd.resolve() if args.cwd else None, check=True)
        return 0
    except (ElfError, ProfileError, ValueError, OSError, subprocess.CalledProcessError) as exc:
        print(f"fuzz launch failed: {exc}", file=sys.stderr)
        return 2
if __name__ == "__main__":
    raise SystemExit(main())

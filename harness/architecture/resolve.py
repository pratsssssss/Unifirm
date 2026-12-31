#!/usr/bin/env python3
"""Resolve validated ELF metadata to an explicit execution capability."""
from __future__ import annotations
import argparse
import json
from pathlib import Path
import sys
from typing import Any
sys.dont_write_bytecode = True
try:
    from .elf import ElfError, identify_elf
    from .architecture import unsupported_identification_reasons
except ImportError:
    from elf import ElfError, identify_elf
    from architecture import unsupported_identification_reasons

DEFAULT_PROFILES = Path(__file__).with_name("profiles.json")
class ProfileError(ValueError):
    pass

def load_profiles(path: str | Path = DEFAULT_PROFILES) -> list[dict[str, Any]]:
    try:
        payload = json.loads(Path(path).read_text(encoding="utf-8"))
        if payload.get("schema_version") not in (1, 2) or not isinstance(payload.get("profiles"), list):
            raise ProfileError("unsupported or malformed profile schema")
        return payload["profiles"]
    except (OSError, json.JSONDecodeError) as exc:
        raise ProfileError(f"cannot load profiles: {exc}") from exc

def _recognizes(info: Any, profile: dict[str, Any]) -> bool:
    expected = profile.get("elf", {})
    if any(getattr(info, key, None) != value for key, value in expected.items()):
        return False
    values = profile.get("recognized_values", {})
    if info.file_type not in values.get("file_type", []):
        return False
    return all(getattr(info, key, None) in values.get(key, [])
               for key in ("abi", "isa", "float_abi"))

def _variant_matches(info: Any, profile: dict[str, Any]) -> bool:
    variants = profile.get("elf_variants")
    return not variants or any(all(getattr(info, key, None) == value
                                   for key, value in variant.items())
                               for variant in variants)

def _profile_metadata_matches(info: Any, profile: dict[str, Any]) -> bool:
    expected = profile.get("elf", {})
    if any(getattr(info, key, None) != value
           for key, value in expected.items() if key != "file_types"):
        return False
    return (_variant_matches(info, profile) and
            not unsupported_identification_reasons(info, profile))


def _profile_matches(info: Any, profile: dict[str, Any]) -> bool:
    expected = profile.get("elf", {})
    if any(getattr(info, key, None) != value for key, value in expected.items() if key != "file_types"):
        return False
    if info.file_type not in expected.get("file_types", []):
        return False
    if unsupported_identification_reasons(info, profile):
        return False
    if not _variant_matches(info, profile):
        return False
    linking = profile.get("linking")
    runtime = profile.get("runtime", {})
    if linking == "static":
        return (info.file_type == 2 and info.interpreter is None and
                not info.has_dynamic_metadata and not info.has_dynamic_dependencies)
    if linking == "dynamic":
        return (info.file_type in (2, 3) and info.interpreter == runtime.get("interpreter") and
                info.has_dynamic_segment and info.has_dynamic_dependencies)
    if runtime.get("kind") == "static-only":
        return (info.file_type == 2 and info.interpreter is None and
                not info.has_dynamic_metadata and not info.has_dynamic_dependencies)
    return True

def resolve_profile(info: Any, profiles: list[dict[str, Any]]) -> dict[str, Any]:
    matches, recognized = [], []
    for profile in profiles:
        if profile.get("recognition_only"):
            if _recognizes(info, profile):
                recognized.append(profile)
            continue
        if _profile_matches(info, profile):
            matches.append(profile)
    if len(matches) > 1:
        raise ProfileError("ambiguous ELF profile; matches: " + ", ".join(p.get("id", "<unnamed>") for p in matches))
    if len(matches) == 1:
        profile = matches[0]
        runtime = profile.get("runtime", {})
        needs_runtime = ((profile.get("linking") == "dynamic") or
                         (runtime.get("kind") == "sysroot-if-dynamic" and info.interpreter is not None))
        if needs_runtime:
            return {**profile, "resolution_status":"recognized-not-executable",
                    "resolution_reason":"compatible profile found; a matching runtime sysroot must be validated"}
        return {**profile, "resolution_status":"execution-supported"}
    summary = (f"class={info.elf_class}, endian={info.endianness}, machine={info.machine_name}, "
               f"type={info.file_type}, abi={info.abi}, isa={info.isa}, float_abi={info.float_abi}, "
               f"interpreter={info.interpreter}, dynamic_needed={list(info.dynamic_needed)}")
    if recognized:
        ase_profile = next((profile for profile in profiles
                            if profile.get("validated_mips_ases") and
                            _profile_metadata_matches(info, profile)), None)
        if ase_profile:
            validated_types = ase_profile.get("elf", {}).get("file_types", [])
            if info.file_type not in validated_types and info.file_type == 3:
                reason = ("MIPS16 ABI/FP tuple matches a validated profile, but ET_DYN "
                          "PIE/shared-object execution is outside its ET_EXEC capability")
            elif info.file_type not in validated_types:
                names = {2: "ET_EXEC", 3: "ET_DYN"}
                reason = (f"MIPS16 ABI/FP tuple matches the validated profile {ase_profile['id']}, but its capability "
                          f"is {'/'.join(names.get(t, str(t)) for t in validated_types)} only, not "
                          f"{names.get(info.file_type, info.file_type)}")
            else:
                reason = ("MIPS16 ABI/FP tuple is validated, but target linkage/runtime "
                          "does not match the validated dynamic musl profile")
        else:
            reason = "; ".join(info.identification_reasons) or (
                "dynamic linkage, PIE, ABI, ISA, floating-point, or linking tuple has no validated capability")
        return {**recognized[0], "resolution_status":"recognized-not-executable",
                "resolution_reason":reason, "target_summary":summary}
    raise ProfileError(f"unsupported or incompatible ELF target ({summary})")

def resolve_target(path: str | Path, profiles_path: str | Path = DEFAULT_PROFILES,
                   sysroot: str | Path | None = None) -> tuple[Any, dict[str, Any]]:
    info = identify_elf(path)
    profile = resolve_profile(info, load_profiles(profiles_path))
    runtime = profile.get("runtime", {})
    needs_runtime = (profile.get("linking") == "dynamic" or
                     (runtime.get("kind") == "sysroot-if-dynamic" and info.interpreter is not None))
    if needs_runtime and sysroot is not None:
        try:
            try:
                from .runtime import validate_runtime
            except ImportError:
                from runtime import validate_runtime
            validate_runtime(info, profile, Path(sysroot))
        except (OSError, ValueError, ElfError) as exc:
            profile = {**profile, "resolution_status":"recognized-not-executable",
                       "resolution_reason":f"runtime validation failed: {exc}"}
        else:
            profile = {**profile, "resolution_status":"execution-supported",
                       "resolution_reason":None}
    return info, profile

def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("target", type=Path)
    parser.add_argument("--profiles", type=Path, default=DEFAULT_PROFILES)
    parser.add_argument("--sysroot", type=Path, help="validate dynamic execution against this guest root")
    parser.add_argument("--json", action="store_true", help="emit resolved profile and ELF metadata as JSON")
    args = parser.parse_args(argv)
    try:
        info, profile = resolve_target(args.target, args.profiles, args.sysroot)
    except (ElfError, ProfileError) as exc:
        print(f"profile resolution failed: {exc}", file=sys.stderr)
        return 2
    result = {"profile": profile, "elf": info.to_dict()}
    if args.json:
        print(json.dumps(result, indent=2, sort_keys=True))
    else:
        print(f"profile: {profile['id']}")
        print(f"resolution: {profile.get('resolution_status', 'recognized-not-executable')}")
        if profile.get("resolution_reason"):
            print(f"reason: {profile['resolution_reason']}")
        print(f"ELF: class={info.elf_class} endian={info.endianness} machine={info.machine_name} type={info.file_type} abi={info.abi} isa={info.isa} float_abi={info.float_abi} interpreter={info.interpreter}")
    return 0
if __name__ == "__main__":
    raise SystemExit(main())
"""Runtime and sysroot validation shared by profile resolution and launchers."""
from __future__ import annotations
from pathlib import Path
from typing import Any
try:
    from .elf import ElfError, identify_elf
    from .architecture import unsupported_identification_reasons
except ImportError:
    from elf import ElfError, identify_elf
    from architecture import unsupported_identification_reasons


def _safe_file(root: Path, candidate: Path, label: str) -> Path:
    try:
        resolved = candidate.resolve(strict=True)
    except (OSError, RuntimeError) as exc:
        raise ValueError(f"runtime {label} is missing or inaccessible: {exc}") from exc
    if root not in resolved.parents:
        raise ValueError(f"runtime {label} escapes the configured sysroot")
    if not resolved.is_file():
        raise ValueError(f"runtime {label} is not a regular file: {resolved}")
    return resolved


def _validate_arm(info: Any, profile: dict[str, Any], sysroot: Path) -> Path:
    runtime = profile.get("runtime", {})
    expected = runtime.get("interpreter")
    if not expected or info.interpreter != expected:
        raise ValueError(f"ARM interpreter mismatch: profile requires {expected!r}, target requests {info.interpreter!r}")
    root = sysroot.resolve(strict=True)
    if not root.is_dir():
        raise ValueError(f"ARM sysroot is not a directory: {root}")
    interp = Path(info.interpreter)
    if not interp.is_absolute() or ".." in interp.parts:
        raise ValueError("unsafe ARM interpreter path")

    def component(candidate: Path, label: str) -> None:
        resolved = _safe_file(root, candidate, label)
        item = identify_elf(resolved)
        if (item.elf_class, item.endianness, item.machine_name, item.abi) != (32, "little", "arm", "eabi5"):
            raise ValueError(f"incompatible ARM runtime {label} ELF class, endianness, machine, or EABI")
        if item.file_type != 3:
            raise ValueError(f"unsupported ARM runtime {label} ELF type {item.file_type}; expected ET_DYN (3)")
        if item.identification_reasons:
            raise ValueError(f"unsupported ARM runtime {label}: {'; '.join(item.identification_reasons)}")

    component(root / str(interp).lstrip("/"), "interpreter")
    for relative in runtime.get("required_files", []):
        rel = Path(relative)
        if rel.is_absolute() or ".." in rel.parts:
            raise ValueError(f"unsafe ARM runtime prerequisite path: {relative}")
        component(root / rel, f"prerequisite {relative}")
    return root


def _validate_mips(info: Any, profile: dict[str, Any], sysroot: Path) -> Path:
    runtime = profile.get("runtime", {})
    expected_interp = runtime.get("interpreter")
    if not expected_interp or info.interpreter != expected_interp:
        raise ValueError(f"MIPS interpreter mismatch: profile requires {expected_interp!r}, target requests {info.interpreter!r}")
    if info.file_type not in (2, 3) or not info.has_dynamic_segment or not info.has_dynamic_dependencies:
        raise ValueError("MIPS dynamic profile requires ET_EXEC/ET_DYN, PT_DYNAMIC, and DT_NEEDED entries")
    if info.dynamic_search_paths:
        raise ValueError("MIPS target RPATH/RUNPATH is not validated by this profile")
    root = sysroot.resolve(strict=True)
    if not root.is_dir():
        raise ValueError(f"MIPS sysroot is not a directory: {root}")
    interp = Path(expected_interp)
    if not interp.is_absolute() or ".." in interp.parts:
        raise ValueError("unsafe MIPS interpreter path")
    search_roots: list[Path] = []
    for raw in runtime.get("library_paths", []):
        rel = Path(raw)
        if not rel.is_absolute() or ".." in rel.parts:
            raise ValueError(f"unsafe MIPS library search path: {raw}")
        search_roots.append(root / str(rel).lstrip("/"))
    if not search_roots:
        raise ValueError("MIPS dynamic profile has no library search paths")

    elf = profile.get("elf", {})
    expected = (elf.get("elf_class"), elf.get("endianness"), "mips")
    if expected[0] != 32 or expected[1] not in ("little", "big"):
        raise ValueError("MIPS runtime profile must declare a supported ELF32 byte order")
    allowed_abi = set(runtime.get("abi", []))
    allowed_isa = set(runtime.get("isa", []))
    allowed_fp = set(runtime.get("float_abi", []))
    loader_candidate = root / str(interp).lstrip("/")
    loader_resolved = _safe_file(root, loader_candidate, "interpreter")
    checked: set[Path] = set()
    pending: list[str] = []

    def validate_component(path: Path, label: str) -> Any:
        resolved = _safe_file(root, path, label)
        if resolved in checked:
            return identify_elf(resolved)
        item = identify_elf(resolved)
        if (item.elf_class, item.endianness, item.machine_name) != expected:
            raise ValueError(f"incompatible MIPS runtime {label} class, endianness, or machine")
        if item.file_type != 3:
            raise ValueError(f"MIPS runtime {label} must be ET_DYN")
        if item.abi not in allowed_abi or item.isa not in allowed_isa or item.float_abi not in allowed_fp:
            raise ValueError(f"incompatible MIPS runtime {label} ABI, ISA, or FP ABI")
        reasons = unsupported_identification_reasons(item, profile)
        if reasons:
            raise ValueError(f"unsupported MIPS runtime {label}: {'; '.join(reasons)}")
        if item.interpreter is not None:
            if item.interpreter != expected_interp:
                raise ValueError(f"MIPS runtime component {label} requests an incompatible interpreter")
            nested_loader = _safe_file(root, root / item.interpreter.lstrip("/"), f"{label} interpreter")
            if nested_loader != loader_resolved:
                raise ValueError(f"MIPS runtime component {label} resolves a different interpreter")
        if item.dynamic_search_paths:
            raise ValueError(f"MIPS runtime component {label} has unvalidated RPATH/RUNPATH")
        checked.add(resolved)
        pending.extend(item.dynamic_needed)
        return item

    validate_component(loader_candidate, "interpreter")
    pending.extend(info.dynamic_needed)
    while pending:
        soname = pending.pop()
        name = Path(soname)
        if name.is_absolute() or len(name.parts) != 1 or soname in (".", ".."):
            raise ValueError(f"unsafe or unsupported MIPS DT_NEEDED path: {soname!r}")
        found = None
        for directory in search_roots:
            candidate = directory / name
            try:
                _safe_file(root, candidate, f"library {soname}")
            except ValueError:
                continue
            found = candidate
            break
        if found is None:
            raise ValueError(f"MIPS sysroot is missing required library {soname!r}")
        resolved = found.resolve(strict=True)
        if resolved not in checked:
            validate_component(found, f"library {soname}")
    return root


def validate_runtime(info: Any, profile: dict[str, Any], sysroot: Path | None) -> Path | None:
    """Validate a profile's target runtime; static targets need no sysroot."""
    runtime = profile.get("runtime", {})
    kind = runtime.get("kind")
    dynamic = info.interpreter is not None or info.has_dynamic_metadata
    if kind == "static-only":
        if dynamic or info.file_type != 2:
            raise ValueError("static profile requires ET_EXEC without interpreter or dynamic metadata")
        if sysroot is not None:
            raise ValueError("static profile does not accept a runtime sysroot")
        return None
    if not dynamic:
        return None
    if sysroot is None:
        raise ValueError(f"dynamic target requires a sysroot ({runtime.get('prefix_env')})")
    if info.machine_name == "arm":
        return _validate_arm(info, profile, sysroot)
    if info.machine_name == "mips":
        return _validate_mips(info, profile, sysroot)
    raise ValueError(f"no runtime validator for {info.machine_name}")

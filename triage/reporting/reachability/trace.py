"""Parse a qemuafl / QEMU-user execution trace into the executed function chain
that ends at the faulting PC. Host-side Python 3, stdlib only.

The dynamic trace is the strongest reachability evidence: not "a path may
exist" but "this exact input executed this call chain into the sink".

Capture the trace alongside the crashing replay, e.g.:
    qemu-arm -L $ROOTFS -d nochain,exec -D trace.log <target> ...
(or AFL_QEMU equivalents). This parser is tolerant: it extracts executed
addresses in order and maps each to its containing function using the function
start-addresses from the Ghidra export.

Lines may optionally tag the binary, e.g.:
    Trace 0x0000ae10 [app_data_center]
Without a tag, addresses map against the primary binary passed in.
"""
from __future__ import annotations

import os
import re
from typing import Any

_HEX = re.compile(r"0x[0-9a-fA-F]+")
_TAG = re.compile(r"\[([^\]]+)\]")
_QEMU_EXEC = re.compile(r"\[[0-9a-fA-F]+/([0-9a-fA-F]+)/[0-9a-fA-F]+/[0-9a-fA-F]+\]")
_MAP_LINE = re.compile(r"^([0-9a-fA-F]+)-([0-9a-fA-F]+)\s+(\S{4})\s+([0-9a-fA-F]+)\s+\S+\s+\S+\s+(.*)$")


def _to_int(h: str) -> int:
    return int(h, 16)


def load_maps(maps_path: str, primary_binary: str | None = None) -> list[tuple[int, int, int, str]]:
    """Parse /proc/self/maps into sorted [(lo, hi, load_base, basename)].

    For non-PIE main binaries mapped at ELF vaddr (e.g. httpd at 0x8000 with
    offset 0), load_base is 0 so guest_va maps directly to ELF vaddr.
    For shared libraries (mapped at runtime base, e.g. 0x40863000 with offset 0),
    load_base is that base so elf_offset = guest_va - load_base.
    """
    mods: dict[str, list[Any]] = {}
    with open(maps_path, "r", encoding="utf-8", errors="replace") as fh:
        for line in fh:
            m = _MAP_LINE.match(line.strip())
            if not m:
                continue
            lo, hi, perms, off, path = (
                int(m.group(1), 16), int(m.group(2), 16), m.group(3),
                int(m.group(4), 16), m.group(5).strip(),
            )
            if not path or path.startswith("[") or "x" not in perms:
                continue
            name = os.path.basename(path)
            entry = mods.setdefault(name, [lo, hi, None])
            entry[0] = min(entry[0], lo)
            entry[1] = max(entry[1], hi)
            if off == 0:
                entry[2] = lo if entry[2] is None else min(entry[2], lo)
    out = []
    for name, (lo, hi, base) in mods.items():
        if base is None:
            base = lo
        # Non-PIE ET_EXEC main binary mapped low (typically < 0x100000): addresses are already ELF vaddrs.
        if (primary_binary and name == primary_binary and lo < 0x1000000) or (not name.endswith(".so") and ".so." not in name and lo < 0x1000000):
            base = 0
        out.append((lo, hi, base, name))
    return sorted(out)


def _function_index(bininfos: list[dict]) -> dict[str, list[tuple[int, int | None, dict]]]:
    """binary -> sorted [(start_addr_int, size_or_None, function)]."""
    idx: dict[str, list[tuple[int, int | None, dict]]] = {}
    for bi in bininfos:
        b = bi["binary"]
        fns = []
        for f in bi.get("functions", []):
            sz = f.get("size")
            fns.append((_to_int(f["addr"]), int(sz) if sz else None, {**f, "binary": b}))
        idx[b] = sorted(fns, key=lambda t: t[0])
    return idx


def _lookup(idx_list: list[tuple[int, int | None, dict]], addr: int) -> dict | None:
    """Nearest function whose start <= addr (bounded by size when present)."""
    lo, hi, best = 0, len(idx_list) - 1, None
    while lo <= hi:
        mid = (lo + hi) // 2
        if idx_list[mid][0] <= addr:
            best = idx_list[mid]
            lo = mid + 1
        else:
            hi = mid - 1
    if best is None:
        return None
    start, size, fn = best
    if size is not None and addr >= start + size:
        return None
    return fn


def _parse_fault_pc(fault_pc: str | None) -> tuple[str | None, int | None]:
    """Accept '0x1234', '1234', or 'libc.so.0+0x3e4c8'."""
    if not fault_pc:
        return None, None
    s = fault_pc.strip()
    if "+" in s:
        mod, off = s.split("+", 1)
        return mod.strip(), _to_int(off.strip())
    return None, _to_int(s)


def executed_chain(trace_path: str, bininfos: list[dict], *,
                   primary_binary: str | None = None,
                   fault_pc: str | None = None,
                   maps_path: str | None = None) -> dict[str, Any]:
    """Return {functions:[...], addresses:[...], reached_fault:bool}.

    functions is the de-duplicated sequence of functions entered, in order."""
    idx = _function_index(bininfos)
    if primary_binary is None and bininfos:
        primary_binary = bininfos[0]["binary"]

    regions = load_maps(maps_path, primary_binary=primary_binary) if maps_path else []
    fault_mod, fault_int = _parse_fault_pc(fault_pc)
    seq_funcs: list[dict] = []
    addrs: list[str] = []
    reached = False

    with open(trace_path, "r", encoding="utf-8", errors="replace") as fh:
        for line in fh:
            qm = _QEMU_EXEC.search(line)
            if qm:
                raw_addr = int(qm.group(1), 16)
                binary = primary_binary
                addr = raw_addr
                if regions:
                    for lo, hi, base, name in regions:
                        if lo <= raw_addr < hi:
                            binary = name
                            addr = raw_addr - base
                            break
            else:
                m = _HEX.search(line)
                if not m:
                    continue
                raw_addr = _to_int(m.group(0))
                tag = _TAG.search(line)
                binary = tag.group(1) if tag and tag.group(1) in idx else primary_binary
                addr = raw_addr
                if regions and not (tag and tag.group(1) in idx):
                    for lo, hi, base, name in regions:
                        if lo <= raw_addr < hi:
                            binary = name
                            addr = raw_addr - base
                            break

            if fault_int is not None:
                if fault_mod is not None:
                    if binary == fault_mod and addr == fault_int:
                        reached = True
                elif raw_addr == fault_int or addr == fault_int:
                    reached = True

            if binary not in idx:
                continue
            addrs.append("0x%08x" % addr)
            fn = _lookup(idx[binary], addr)
            if fn is not None:
                key = (fn["binary"], fn["addr"])
                if not seq_funcs or (seq_funcs[-1]["binary"], seq_funcs[-1]["addr"]) != key:
                    seq_funcs.append(fn)

    return {"functions": seq_funcs, "addresses": addrs, "reached_fault": reached}


def render_chain(chain: dict[str, Any]) -> list[str]:
    out = []
    for fn in chain["functions"]:
        name = fn.get("name", "")
        out.append(f"{fn['binary']}: {name} @ {fn['addr']}".rstrip())
    return out

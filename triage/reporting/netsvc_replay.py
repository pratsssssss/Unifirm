"""Replay helpers of the network-service targets (8_netsvc/<adapter>/replay.json, written by
engine/netsvc/run_netsvc.sh), used by triage/reporting/finalize.py and tested in harness/architecture/tests.

replay.json: {"target": <path in the image>, "args": [...], "env": {NETIN_*: ...}, "preload": ["{SHIM}", ...],
              "shim": <file name of the shim in build/>, "stdin": true}
Placeholders: {ROOTFS} = the image's root file system, {NETIN} = the model folder (netin/), {SHIM} = the shim .so.
"""
from __future__ import annotations

import json
import os
import shlex

PLACEHOLDERS = ("{ROOTFS}", "{NETIN}", "{SHIM}")


def load(adir: str) -> dict | None:
    p = os.path.join(adir, "replay.json")
    try:
        with open(p, encoding="utf-8") as fh:
            r = json.load(fh)
    except (OSError, ValueError):
        return None
    return r if isinstance(r, dict) and "target" in r else None


def fill(value: str, rootfs: str, netin: str, shim: str) -> str:
    return value.replace("{ROOTFS}", rootfs).replace("{NETIN}", netin).replace("{SHIM}", shim)


def command(r: dict, qemu: str, rootfs: str, netin: str, shim: str, trace: bool = False) -> tuple[list[str], dict[str, str]]:
    """(argv, guest environment additions) for one replay under plain QEMU. The environment is passed through the
    host environment (QEMU hands it to the guest); LD_PRELOAD goes with -E so that it is set in the guest only."""
    pre = ":".join(fill(p, rootfs, netin, shim) for p in r.get("preload", []))
    cmd = [qemu]
    if trace:
        cmd += ["-d", "exec,nochain", "-D", "/dev/stderr"]
    cmd += ["-L", rootfs, "-E", "LD_PRELOAD=" + pre, os.path.join(rootfs, r["target"].lstrip("/"))]
    cmd += [fill(a, rootfs, netin, shim) for a in r.get("args", [])]
    env = {k: fill(v, rootfs, netin, shim) for k, v in r.get("env", {}).items()}
    return cmd, env


def parse_maps(text: str, rootfs: str | None = None) -> list[tuple[int, int, str]]:
    """(start, end, path) of the file-backed mappings of a /proc/self/maps text. QEMU shows the guest's address
    ranges but the host file names: with rootfs given, a path below it is turned back into the image path."""
    root = os.path.normpath(rootfs) if rootfs else None
    out = []
    for line in text.splitlines():
        f = line.split(None, 5)
        if len(f) < 6 or "-" not in f[0]:
            continue
        a, b = f[0].split("-", 1)
        path = f[5].strip()
        if root and path.startswith(root + "/"):
            path = path[len(root):]
        try:
            out.append((int(a, 16), int(b, 16), path))
        except ValueError:
            continue
    return out


def module_of(maps: list[tuple[int, int, str]], pc: int) -> tuple[str, int] | None:
    """(module path, pc - the module's lowest mapping) for a pc inside a file-backed mapping, else None. For a PIE or
    a shared library the lowest mapping is its load base (offset = address in the ELF); for ET_EXEC it is the
    first PT_LOAD (offset from the image start, as finalize.py reports ET_EXEC targets)."""
    for start, end, path in maps:
        if start <= pc < end and path.startswith("/"):
            base = min(s for s, _e, p in maps if p == path)
            return path, pc - base
    return None


def sh_word(value: str, vars_: dict[str, str]) -> str:
    """A shell word for value with each placeholder replaced by a double-quoted shell variable (repro.sh)."""
    parts, rest = [], value
    while rest:
        hits = [(rest.find(p), p) for p in vars_ if rest.find(p) >= 0]
        if not hits:
            parts.append(shlex.quote(rest))
            break
        i, p = min(hits)
        if i:
            parts.append(shlex.quote(rest[:i]))
        parts.append(f'"{vars_[p]}"')
        rest = rest[i + len(p):]
    return "".join(parts) or "''"

#!/usr/bin/env python3
"""static_report.py <rootfs> <out.json> <module rel path>...: static facts of a network-service target and the
libraries on its request path, read without section headers (harness/architecture/dynsyms.py).

Per module: ELF type, MIPS16 ASE flag, DT_NEEDED, number of imports/exports, and the imported functions that are
classic memory-safety or command-injection sinks, each with its global GOT slot (the address MIPS code loads the
callee from: lw t9, off(gp)). That is the extent of it: the call sites of those imports are NOT resolved, because most
code of these OpenWrt builds is MIPS16, which the vendored capstone cannot decode (docs/MIPS_NETWORK_TARGETS.md).
So this is an inventory of sinks per module, not a handler -> sink reachability analysis; the ARM static stage
(engine/static_analysis) is not replaced by it and stays reported as unsupported on MIPS.
"""
from __future__ import annotations

import json
import struct
import sys
from pathlib import Path

sys.dont_write_bytecode = True
sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "harness" / "architecture"))
from dynsyms import DynsymError, read_dynsyms  # noqa: E402

SINKS = {
    "memcpy": "copy", "memmove": "copy", "strcpy": "copy", "strncpy": "copy", "stpcpy": "copy", "strcat": "copy",
    "strncat": "copy", "sprintf": "format", "vsprintf": "format", "snprintf": "format", "vsnprintf": "format",
    "sscanf": "parse", "fscanf": "parse", "scanf": "parse", "gets": "copy", "fgets": "read", "read": "read",
    "recv": "read", "recvfrom": "read", "recvmsg": "read", "realpath": "path", "system": "exec", "popen": "exec",
    "execl": "exec", "execv": "exec", "execve": "exec", "execvp": "exec", "alloca": "stack", "strtok": "parse",
    "json_tokener_parse": "parse", "json_tokener_parse_ex": "parse", "blobmsg_add_json_from_string": "parse",
    "blobmsg_add_json_element": "parse", "dn_expand": "parse", "inet_pton": "parse",
}


def mips16(path: Path) -> bool | None:
    try:
        b = path.read_bytes()[:52]
        if b[:4] != b"\x7fELF" or b[18:20] not in (b"\x08\x00", b"\x00\x08"):
            return None
        flags, = struct.unpack_from("<I" if b[5] == 1 else ">I", b, 36)
        return bool(flags & 0x04000000)
    except OSError:
        return None


def report(rootfs: Path, modules: list[str]) -> dict:
    out = {"modules": [], "note": __doc__.split("\n\n", 2)[1].replace("\n", " ")}
    for rel in modules:
        p = rootfs / rel.lstrip("/")
        entry = {"module": "/" + rel.lstrip("/"), "present": p.is_file()}
        if not p.is_file():
            out["modules"].append(entry)
            continue
        try:
            d = read_dynsyms(p)
        except (OSError, DynsymError, struct.error) as exc:
            entry["error"] = str(exc)
            out["modules"].append(entry)
            continue
        got = {g["symbol"]: g["got_vaddr"] for g in (d.get("got") or {}).get("global_entries", [])}
        sinks = [{"import": n, "kind": SINKS[n], "got_slot": f"0x{got[n]:x}" if n in got else None}
                 for n in sorted(set(d["imports"])) if n in SINKS]
        entry.update(elf_type={2: "ET_EXEC", 3: "ET_DYN"}.get(d["type"], d["type"]), mips16=mips16(p),
                     needed=d["needed"], imports=len(d["imports"]), exports=len(d["exports"]), sinks=sinks,
                     call_sites="not resolved (MIPS16 code is not decoded)")
        out["modules"].append(entry)
    return out


def main(argv: list[str]) -> int:
    if len(argv) < 3:
        print(__doc__, file=sys.stderr)
        return 2
    r = report(Path(argv[0]), argv[2:])
    Path(argv[1]).write_text(json.dumps(r, indent=1) + "\n", encoding="utf-8")
    for m in r["modules"]:
        print(f"static: {m['module']}: " + (f"{m.get('elf_type')}, MIPS16 {m.get('mips16')}, {m.get('imports')} imports, "
                                           f"sink imports: {', '.join(s['import'] for s in m.get('sinks', [])) or 'none'}"
                                           if m.get("present") and "error" not in m else m.get("error", "absent")))
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))

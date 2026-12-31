#!/usr/bin/env python3
"""
Layer 1 helper: build AFL_QEMU_INST_RANGES covering ONLY the target code --
httpd + libCfm.so + libcommon.so + libdispatch_grad.so (Layer 4) -- and
EXCLUDING uClibc / ld-uClibc (noise + slow, no useful signal).

qemuafl's AFL_QEMU_INST_RANGES takes absolute guest address ranges, and shared
libs land at runtime mmap addresses, so we read them from a /proc/self/maps
snapshot taken inside the guest (capture_maps.sh does a 1-shot dry run).
httpd is ET_EXEC -> its range is fixed ([0x8000..] from the ELF) and needs no
snapshot, but we take it from maps too for consistency.

Usage:  python3 emit_inst_ranges.py <maps_file>
Output: one line  AFL_QEMU_INST_RANGES=<a-b>,<c-d>,...   (ready to `export`)
"""
import sys, re, os

# Pure whitelist: instrument exactly our target modules. Everything else (uClibc,
# libc.so.0, ld-uClibc, ld-linux, heap, stack, vdso) is excluded by omission.
# PORTABILITY (P5): the DEFAULT names fit this GoAhead httpd and a similar-version
# sibling (same lib names). For a sibling whose handler code lives in differently-named
# or additional libs, extend the set WITHOUT editing code via the env var
# UNIFIRM_INST_INCLUDE (comma-separated substrings), e.g.
#     UNIFIRM_INST_INCLUDE="libChipApi.so,libvos_util.so" ./run_dispatch.sh
# The addresses themselves are always read live from the guest map, so only the
# module-NAME set is binary-specific.
INCLUDE = ["bin/httpd", "libcfm.so", "libcommon.so", "libdispatch_grad"]
_extra = os.environ.get("UNIFIRM_INST_INCLUDE", "")
INCLUDE += [x.strip().lower() for x in _extra.split(",") if x.strip()]

def wanted(path):
    p = path.lower()
    return any(x in p for x in INCLUDE)

def main():
    maps = open(sys.argv[1]).read().splitlines() if len(sys.argv) > 1 else sys.stdin.read().splitlines()
    # merge all executable (r-x) segments per module into [min_start, max_end]
    mod = {}
    for line in maps:
        m = re.match(r'([0-9a-f]+)-([0-9a-f]+)\s+(\S{4})\s+\S+\s+\S+\s+\S+\s+(.*)$', line)
        if not m:
            continue
        start, end, perms, path = int(m.group(1),16), int(m.group(2),16), m.group(3), m.group(4).strip()
        if not path or not wanted(path):
            continue
        if 'x' not in perms:          # only executable segments carry code to instrument
            continue
        key = path
        lo, hi = mod.get(key, (start, end))
        mod[key] = (min(lo, start), max(hi, end))
    if not mod:
        sys.stderr.write("emit_inst_ranges: no target modules found in maps "
                         "(is the dry-run capturing the right process?)\n")
        sys.exit(1)
    ranges = []
    for path, (lo, hi) in sorted(mod.items(), key=lambda kv: kv[1][0]):
        ranges.append(f"0x{lo:x}-0x{hi:x}")
        sys.stderr.write(f"  instrument {path:40} 0x{lo:x}-0x{hi:x}\n")
    print("AFL_QEMU_INST_RANGES=" + ",".join(ranges))

if __name__ == "__main__":
    main()

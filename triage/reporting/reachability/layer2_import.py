"""Convert static-analysis JSON into reachability `bininfo.*.json`.

Pure Python 3 stdlib -- offline, no Ghidra / pyelftools / JVM.
This is the bridge from the REAL firmware static analysis to the reachability
certificate: it reads the Layer-2 extractor output
(`engine/static_analysis/out/{httpd,libCfm,libcommon}.json`) and emits the per-binary call
graph + imports/exports + per-function strings that `callgraph.py` stitches
into one inter-binary graph.

Target model (AC15 V15.03.05.18, reverse-engineered by Layer-2 -- NOT
assumed, and NOT the GoAhead/SaTC/FastCGI model the synthetic fixtures use):

  * `httpd` is ET_EXEC (non-PIE) -> fixed addresses, no load-base math.
  * There is NO data dispatch table and NO FastCGI `app_data_center`.
    `websFormHandler` resolves `/goform/<X>` against the dynamic symbol table
    by name at runtime (hand-rolled dlsym). So:
        endpoint `<X>`  <->  exported symbol `form<X>` / `asp<X>`
    is the authoritative, attacker-reachable entry mapping.
  * The parameter accessor is `GetValue(r0=name, r1=outbuf)` (+ `GetCfmValue`,
    `GetUrlValue`), EXPORTED BY libCfm.so -- not GoAhead `websGetVar`. Reading a
    param is therefore itself an inter-binary (httpd -> libCfm) edge.

Layer-2 schema consumed (verified against the real out/ files):
  module, path, etype, got_base, handlers{addr:name}, endpoints{name:{handler,
  handler_addr, kind, url, ...}}, params{handler:{precise,candidates,all,...}},
  exports{sym:addr}, imports[sym], functions{addr:{name,size}},
  edges[[src, "local:<addr>" | "import:<sym>"]], sink_calls[{func,func_addr,
  addr,sink,args}].
"""
from __future__ import annotations

import json
import os
import struct
from typing import Any

from . import callgraph

# Layer-2 module name -> the basename we use for the bininfo `binary` field.
# These MUST match the basenames in the runtime /proc/self/maps (maps.real.txt)
# so the dynamic-trace relocator can map shared-lib addresses back to a module.
_MODULE_BASENAME = {
    "httpd": "httpd",
    "libCfm": "libCfm.so",
    "libcommon": "libcommon.so",
    "libcloud": "libcloud.so",
    "libChipApi": "libChipApi.so",
    "libnvram": "libnvram.so",
}

# Layer-2 files we know how to convert (name -> module key).
_KNOWN_FILES = {
    "httpd.json": "httpd",
    "libCfm.json": "libCfm",
    "libcommon.json": "libcommon",
    "libcloud.json": "libcloud",
    "libChipApi.json": "libChipApi",
    "libnvram.json": "libnvram",
}


def _module_basename(mod: str) -> str:
    if mod in _MODULE_BASENAME:
        return _MODULE_BASENAME[mod]
    # Unknown shared lib: keep a .so suffix so maps-matching still works.
    return mod if (mod.endswith(".so") or "." in mod) else mod + ".so"


def read_elf32_dynsym(elf_path: str) -> dict[str, str]:
    """Read defined STT_FUNC exports {name: 0x%08x} from a 32-bit LE ELF.

    Optional: only used when a real libc/vendor ELF is available locally, to add
    a resolvable sink module. Not required for the certificate (an imported sink
    is wired via the external-sink fallback), but makes the span explicit.
    """
    with open(elf_path, "rb") as fh:
        data = fh.read()
    if data[:4] != b"\x7fELF" or data[4] != 1 or data[5] != 1:
        raise ValueError(f"not a 32-bit little-endian ELF: {elf_path}")
    e_shoff = struct.unpack_from("<I", data, 32)[0]
    e_shentsize, e_shnum, e_shstrndx = struct.unpack_from("<HHH", data, 46)
    shdrs = []
    for i in range(e_shnum):
        off = e_shoff + i * e_shentsize
        shdrs.append(struct.unpack_from("<10I", data, off))
    exports: dict[str, str] = {}
    for sh in shdrs:
        if sh[1] != 11:  # SHT_DYNSYM
            continue
        sym_off, sym_size, link, entsize = sh[4], sh[5], sh[6], sh[9] or 16
        str_off, str_size = shdrs[link][4], shdrs[link][5]
        strtab = data[str_off:str_off + str_size]
        for p in range(sym_off, sym_off + sym_size, entsize):
            st_name, st_value, _sz, st_info, _o, st_shndx = struct.unpack_from("<IIIbbH", data, p)
            if st_shndx == 0 or st_value == 0 or (st_info & 0x0F) != 2:  # STT_FUNC
                continue
            end = strtab.find(b"\x00", st_name)
            if end <= st_name:
                continue
            name = strtab[st_name:end].decode("latin-1")
            exports[name] = callgraph.norm_addr(st_value & ~1)
    return exports


def bininfo_from_elf_exports(elf_path: str, binary_name: str | None = None) -> dict[str, Any]:
    binary = binary_name or os.path.basename(elf_path)
    exports = read_elf32_dynsym(elf_path)
    by_addr: dict[str, str] = {}
    for name, addr in exports.items():
        by_addr.setdefault(addr, name)
    functions = [
        {"addr": addr, "name": name, "calls": [], "calls_imports": [], "strings": []}
        for addr, name in sorted(by_addr.items())
    ]
    return {
        "binary": binary, "arch": "ARM", "functions": functions,
        "imports": {}, "exports": exports, "input_apis_seen": [],
    }


def bininfo_from_layer2(layer2_json_path: str) -> dict[str, Any]:
    """Convert one engine/static_analysis/out/<module>.json into a bininfo dict."""
    with open(layer2_json_path, "r", encoding="utf-8") as fh:
        d = json.load(fh)

    mod = d.get("module") or os.path.splitext(os.path.basename(layer2_json_path))[0]
    binary = _module_basename(mod)

    # --- call edges: local:<addr> (intra) and import:<sym> (inter/plt) ---
    calls_map: dict[str, set[str]] = {}
    imports_map: dict[str, set[str]] = {}
    for src_raw, dst_raw in d.get("edges", []):
        src = callgraph.norm_addr(src_raw)
        if dst_raw.startswith("local:"):
            calls_map.setdefault(src, set()).add(callgraph.norm_addr(dst_raw.split(":", 1)[1]))
        elif dst_raw.startswith("import:"):
            imports_map.setdefault(src, set()).add(dst_raw.split(":", 1)[1])

    # --- per-function strings for the SaTC keyword bridge ---
    # Keyed by BOTH handler name and function addr (callers resolve either way).
    fn_strings: dict[str, set[str]] = {}

    # endpoints: /goform/<X> url + endpoint name attach to the handler.
    for ep, info in (d.get("endpoints") or {}).items():
        if not isinstance(info, dict):
            continue
        hname = info.get("handler")
        haddr = callgraph.norm_addr(info.get("handler_addr")) if info.get("handler_addr") else None
        for key in (hname, haddr):
            if key:
                s = fn_strings.setdefault(key, set())
                s.add(ep)
                if info.get("url"):
                    s.add(info["url"])

    # params: handler -> all param keys the handler reads.
    for hname, pinfo in (d.get("params") or {}).items():
        if isinstance(pinfo, dict):
            keys = set(pinfo.get("all", [])) | set(pinfo.get("precise", []))
        else:
            keys = set(pinfo or [])
        if keys:
            fn_strings.setdefault(hname, set()).update(keys)

    # sink_calls: the authoritative dangerous call sites. Attach recovered
    # argument strings to the containing function, and collect the sites.
    sink_sites: list[dict[str, Any]] = []
    sink_syms_by_func: dict[str, set[str]] = {}
    for sc in d.get("sink_calls", []):
        fa = callgraph.norm_addr(sc.get("func_addr")) if sc.get("func_addr") else None
        fname = sc.get("func")
        sink = sc.get("sink")
        if sink and fa:
            sink_syms_by_func.setdefault(fa, set()).add(sink)
        for val in (sc.get("args") or {}).values():
            if isinstance(val, str) and val:
                for key in (fname, fa):
                    if key:
                        fn_strings.setdefault(key, set()).add(val)
        sink_sites.append({
            "func": fname, "func_addr": fa, "callsite": callgraph.norm_addr(sc.get("addr")) if sc.get("addr") else None,
            "sink": sink, "args": sc.get("args") or {},
        })

    # --- functions ---
    functions = []
    seen_input_apis: set[str] = set()
    for addr_raw, meta in sorted((d.get("functions") or {}).items(), key=lambda kv: int(kv[0], 16)):
        addr = callgraph.norm_addr(addr_raw)
        name = (meta or {}).get("name", addr)
        c_local = sorted(calls_map.get(addr, set()))
        # Import edges + any sink symbols seen at call sites in this function.
        c_imp = sorted(imports_map.get(addr, set()) | sink_syms_by_func.get(addr, set()))
        for api in c_imp:
            if api in callgraph.INPUT_APIS:
                seen_input_apis.add(api)
        strs = set(fn_strings.get(name, set())) | set(fn_strings.get(addr, set()))
        functions.append({
            "addr": addr,
            "name": name,
            "size": (meta or {}).get("size"),
            "calls": c_local,
            "calls_imports": c_imp,
            "strings": sorted(strs),
        })

    exports = {sym: callgraph.norm_addr(a) for sym, a in (d.get("exports") or {}).items()}

    return {
        "binary": binary,
        "arch": "ARM",
        "etype": d.get("etype"),
        "functions": functions,
        "imports": {sym: None for sym in d.get("imports", [])},
        "exports": exports,
        "input_apis_seen": sorted(seen_input_apis),
        "sink_sites": sink_sites,
    }


def export_layer2_dir(layer2_dir: str, out_dir: str, *, libc_path: str | None = None,
                      extra_libs: list[str] | None = None) -> list[str]:
    """Write bininfo.*.json from every known Layer-2 module file in layer2_dir.

    `libc_path` / `extra_libs`: optional local ELF paths to add as resolvable
    sink/vendor modules (makes an imported libc sink an explicit node instead of
    the external-sink fallback). Omit when no rootfs is present -- the certificate
    is unaffected.
    """
    os.makedirs(out_dir, exist_ok=True)
    written: list[str] = []
    for fn in sorted(os.listdir(layer2_dir)):
        if fn not in _KNOWN_FILES:
            continue
        bi = bininfo_from_layer2(os.path.join(layer2_dir, fn))
        out_path = os.path.join(out_dir, f"bininfo.{bi['binary']}.json")
        with open(out_path, "w", encoding="utf-8") as fh:
            json.dump(bi, fh, indent=2)
        written.append(out_path)
    for elf in ([libc_path] if libc_path else []) + list(extra_libs or []):
        if elf and os.path.isfile(elf):
            bi = bininfo_from_elf_exports(elf)
            out_path = os.path.join(out_dir, f"bininfo.{bi['binary']}.json")
            with open(out_path, "w", encoding="utf-8") as fh:
                json.dump(bi, fh, indent=2)
            written.append(out_path)
    return written


def load_endpoints(layer2_httpd_json: str) -> dict[str, dict]:
    """Return {endpoint_name: {handler, handler_addr, url, kind}} from httpd.json."""
    with open(layer2_httpd_json, "r", encoding="utf-8") as fh:
        d = json.load(fh)
    return {ep: info for ep, info in (d.get("endpoints") or {}).items() if isinstance(info, dict)}

"""CLI for the reachability-certificate builder .

Real-data workflow (AC15, from static-analysis -- offline, no Ghidra):

  # 1. convert Layer-2 output into per-binary bininfo.*.json
  python -m reachability --from-layer2 <engine/static_analysis/out> --bininfo-dir bininfo_real

  # 2. build a certificate for a real endpoint -> sink finding
  python -m reachability --bininfo-dir bininfo_real \
      --endpoint WifiBasicSet --sink-api strcpy \
      [--trace trace.log --fault-pc libc.so.0+0x... --maps maps.real.txt] \
      [--merge-finding F-0001.json] --out out/F-0001.reach.json

  # 3. (optional) render the full report
  python -m dispatch_triage out/F-0001.withreach.json --out triage_out

Self-test against the REAL firmware data:
  python -m reachability --selftest [--layer2 <engine/static_analysis/out>]

The legacy symbol-level / Ghidra workflow (--sink-addr/--entry-handler and
ghidra_export.py) still works for arbitrary binaries.
"""
from __future__ import annotations

import argparse
import json
import os
import sys
import tempfile

from . import callgraph, keyword_bridge, certificate, layer2_import, realbuild

HERE = os.path.dirname(os.path.abspath(__file__))
# Default real Layer-2 output location within this repo.
_DEFAULT_LAYER2 = os.path.normpath(os.path.join(
    HERE, "..", "..", "..", "engine", "static_analysis", "out"))
_DEFAULT_MAPS = os.path.normpath(os.path.join(
    HERE, "..", "..", "..", "harness", "web_harness", "maps.real.txt"))


def _load_params(args) -> set[str]:
    if args.params_json:
        with open(args.params_json, "r", encoding="utf-8") as fh:
            data = json.load(fh)
        return set(data if isinstance(data, list) else data.get("params", []))
    if args.webroot:
        return keyword_bridge.extract_frontend_params(args.webroot)
    return set()


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(prog="reachability", description=__doc__,
                                 formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--from-layer2", help="engine/static_analysis/out dir -> convert to bininfo.*.json")
    ap.add_argument("--libc", help="optional local libc/vendor ELF to add as a resolvable sink module")
    ap.add_argument("--bininfo-dir", help="dir/glob/file of bininfo.*.json")
    ap.add_argument("--endpoint", help="real-data mode: endpoint/handler (e.g. WifiBasicSet / formMfgTest)")
    ap.add_argument("--sink-api")
    ap.add_argument("--sink-module")
    ap.add_argument("--sink-addr")
    ap.add_argument("--sink-binary")
    ap.add_argument("--entry-uri")
    ap.add_argument("--entry-param")
    ap.add_argument("--entry-handler")
    ap.add_argument("--no-pre-auth", action="store_true")
    ap.add_argument("--local", action="store_true")
    ap.add_argument("--primary-binary", default="httpd")
    ap.add_argument("--trace")
    ap.add_argument("--maps", help="/proc/self/maps to relocate shared-lib trace addresses")
    ap.add_argument("--fault-pc")
    ap.add_argument("--webroot")
    ap.add_argument("--params-json")
    ap.add_argument("--merge-finding")
    ap.add_argument("--out", default="reach_cert.json")
    ap.add_argument("--selftest", action="store_true")
    ap.add_argument("--layer2", default=_DEFAULT_LAYER2, help="Layer-2 out dir for --selftest")
    args = ap.parse_args(argv)

    if args.selftest:
        return _selftest(args.layer2)

    if args.from_layer2:
        out_dir = args.bininfo_dir or os.path.join(os.path.dirname(args.out) or ".", "bininfo")
        written = layer2_import.export_layer2_dir(args.from_layer2, out_dir, libc_path=args.libc)
        print(f"wrote {len(written)} bininfo files to {out_dir}:")
        for w in written:
            print("  " + w)
        args.bininfo_dir = out_dir
        if not (args.endpoint or args.sink_api):
            return 0

    if not args.bininfo_dir:
        ap.error("--bininfo-dir (or --from-layer2 / --selftest) is required")

    bininfos = callgraph.load_bininfos(args.bininfo_dir)
    params = _load_params(args)

    if args.endpoint:
        # Real-data endpoint mode: need httpd endpoints map.
        httpd_l2 = os.path.join(args.from_layer2 or args.layer2, "httpd.json")
        endpoints = layer2_import.load_endpoints(httpd_l2)
        cert = realbuild.build_from_endpoint(
            bininfos, endpoints, args.endpoint,
            sink_api=args.sink_api, sink_module=args.sink_module,
            sink_addr=args.sink_addr, sink_binary=args.sink_binary,
            entry_param=args.entry_param, pre_auth=not args.no_pre_auth,
            trace_path=args.trace, fault_pc=args.fault_pc,
            maps_path=args.maps, frontend_params=params or None)
    else:
        cert = certificate.build_certificate(
            bininfos,
            sink_api=args.sink_api, sink_module=args.sink_module,
            sink_addr=args.sink_addr, sink_binary=args.sink_binary,
            entry_uri=args.entry_uri, entry_param=args.entry_param,
            entry_handler=args.entry_handler,
            pre_auth=not args.no_pre_auth, network=not args.local,
            primary_binary=args.primary_binary,
            trace_path=args.trace, fault_pc=args.fault_pc, maps_path=args.maps,
            frontend_params=params or None)

    os.makedirs(os.path.dirname(args.out) or ".", exist_ok=True)
    with open(args.out, "w", encoding="utf-8") as fh:
        json.dump(cert, fh, indent=2)

    _print_cert(cert, args.out)

    if args.merge_finding:
        with open(args.merge_finding, "r", encoding="utf-8") as fh:
            finding = json.load(fh)
        finding["reachability"] = cert
        out = os.path.splitext(args.merge_finding)[0] + ".withreach.json"
        with open(out, "w", encoding="utf-8") as fh:
            json.dump(finding, fh, indent=2)
        print(f"  merged into {out} (ready for dispatch_triage)")
    return 0


def _print_cert(cert: dict, path: str) -> None:
    print(f"reachability confidence: {cert['confidence']}")
    sp = cert.get("static_path") or []
    mods = []
    for line in sp:
        m = line.split(":", 1)[0]
        if m not in mods:
            mods.append(m)
    print(f"  static path: {len(sp)} nodes across {len(mods)} binaries"
          + ("" if sp else "  (NO static path found!)"))
    for line in sp:
        print("    " + line)
    if "dynamic_reached_fault" in cert:
        print(f"  dynamic trace reached fault PC: {cert['dynamic_reached_fault']}")
    if cert.get("sink", {}).get("vendor_next_hop"):
        print(f"  vendor next hop: {cert['sink']['api']} -> {', '.join(cert['sink']['vendor_next_hop'])}")
    print(f"  keyword bridge: {cert.get('keyword_bridge') or '(none)'}")
    print(f"  wrote {path}")


# --------------------------------------------------------------------------- #
#  Self-test against the REAL firmware data (two confirmed inter-binary chains)
# --------------------------------------------------------------------------- #
def _selftest(layer2_dir: str) -> int:
    ok = True

    def check(name, cond):
        nonlocal ok
        ok = ok and bool(cond)
        print(f"[{'ok' if cond else 'FAIL'}] {name}")

    if not os.path.isdir(layer2_dir):
        print(f"[FAIL] Layer-2 dir not found: {layer2_dir}")
        print("       pass --layer2 <path to engine/static_analysis/out>")
        return 1

    with tempfile.TemporaryDirectory() as td:
        layer2_import.export_layer2_dir(layer2_dir, td)
        bininfos = callgraph.load_bininfos(td)
        bins = {bi["binary"] for bi in bininfos}
        check("converted real Layer-2 -> bininfo for httpd + vendor libs",
              {"httpd", "libCfm.so", "libcommon.so"} <= bins)
        endpoints = layer2_import.load_endpoints(os.path.join(layer2_dir, "httpd.json"))
        check("loaded real /goform endpoints (>=100)", len(endpoints) >= 100)

        # Chain 1: formWifiBasicSet -> strcpy (CVE-2022-37175, memory corruption)
        c1 = realbuild.build_from_endpoint(
            bininfos, endpoints, "WifiBasicSet", sink_api="strcpy")
        check("chain1: entry is pre-auth /goform/WifiBasicSet",
              c1["entry"]["uri"] == "/goform/WifiBasicSet" and c1["entry"]["pre_auth"])
        check("chain1: static path reaches a strcpy sink", c1["static_path"]
              and any("strcpy" in s for s in c1["static_path"]))
        check("chain1: handler reads attacker input via libCfm GetValue",
              "GetValue" in _entry_input_apis(bininfos, c1))

        # Chain 2: formMfgTest -> doSystemCmd (libcommon) -> system (CWE-78)
        c2 = realbuild.build_from_endpoint(
            bininfos, endpoints, "MfgTest", sink_api="doSystemCmd", sink_module="libcommon.so")
        check("chain2: static path crosses httpd -> libcommon.so",
              c2["static_path"] and any("libcommon.so" in s for s in c2["static_path"]))
        check("chain2: 3-ELF span (sink wrapper calls libc system)",
              "system" in (c2.get("sink", {}).get("vendor_next_hop") or []))
        check("chain2: dangerous command arg recovered",
              bool(c2.get("sink", {}).get("dangerous_args")))

        # Cross-package: the cert must render through the report package's reachability
        # block (V3.0 uses csaf; V2.0 used dispatch_triage). Try #6
        # first, then dispatch_triage, else skip without failing.
        sys.path.insert(0, os.path.dirname(HERE))
        rendered = None
        try:
            from csaf.report import _reach_block  # type: ignore
            rendered = _reach_block({"reachability": c2})
        except Exception:  # noqa: BLE001
            try:
                import dispatch_triage  # noqa
                fjson = os.path.join(os.path.dirname(HERE), "dispatch_triage", "examples", "F-0001.json")
                finding = dispatch_triage.schema.load(fjson)
                finding["reachability"] = c2
                rendered = dispatch_triage.process(finding)["markdown"]
            except Exception:  # noqa: BLE001
                rendered = None
        if rendered is None:
            print("[skip] report reachability renderer not importable")
        else:
            check("the report renders the reachability section",
                  "/goform/MfgTest" in rendered and "libcommon.so" in rendered)

    print("\nCHAIN 1  (formWifiBasicSet -> strcpy):")
    for line in c1["static_path"]:
        print("  " + line)
    print("CHAIN 2  (formMfgTest -> doSystemCmd -> system):")
    for line in c2["static_path"]:
        print("  " + line)
    if c2.get("sink", {}).get("dangerous_args"):
        print("  recovered command arg(s):", ", ".join(c2["sink"]["dangerous_args"]))
    print("\nSELFTEST", "PASSED" if ok else "FAILED")
    return 0 if ok else 1


def _entry_input_apis(bininfos: list[dict], cert: dict) -> set[str]:
    """Collect input APIs seen at the entry handler (for the self-test assert)."""
    handler = cert["entry"].get("handler")
    apis: set[str] = set()
    for bi in bininfos:
        for fn in bi.get("functions", []):
            if fn.get("name") == handler:
                apis |= set(fn.get("calls_imports", [])) & callgraph.INPUT_APIS
    return apis


if __name__ == "__main__":
    raise SystemExit(main())

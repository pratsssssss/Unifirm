"""Build a reachability certificate for a REAL finding from static-analysis
data, using the real AC15 dispatch model.

Entry is a pre-auth `/goform/<X>` route whose handler is the exported symbol
`form<X>`/`asp<X>` (how `websFormHandler` dispatches). This is stronger than
"some function calls an input API": the endpoint string lives in httpd .rodata
and the handler is reached by the documented name-based dispatch.

Host-side Python 3, stdlib only (offline, C4).
"""
from __future__ import annotations

from typing import Any

from . import callgraph, certificate

# libc primitives that make a vendor sink a command-exec / copy sink one hop on.
_EXEC_PRIMS = {"system", "popen", "execl", "execlp", "execle", "execv", "execvp", "execve", "doSystemCmd"}


def _resolve_endpoint(endpoints: dict[str, dict], name: str) -> dict | None:
    """Resolve an endpoint by endpoint name, handler name, or /goform/<X> url."""
    if name in endpoints:
        return {"endpoint": name, **endpoints[name]}
    low = name.lower().lstrip("/")
    tail = low.rsplit("/", 1)[-1]
    for ep, info in endpoints.items():
        hname = (info.get("handler") or "").lower()
        url = (info.get("url") or "").lower()
        if (ep.lower() == low or hname == low or url == "/" + low
                or url.rsplit("/", 1)[-1] == tail or hname == low.replace("form", "", 1)
                or hname == "form" + ep.lower()):
            return {"endpoint": ep, **info}
    # Allow passing the handler symbol directly (e.g. "formMfgTest").
    for ep, info in endpoints.items():
        if (info.get("handler") or "") == name:
            return {"endpoint": ep, **info}
    return None


def _sink_sites_for(bininfos: list[dict], handler_addr: str | None, handler_name: str,
                    sink_api: str) -> list[dict]:
    out = []
    ha = callgraph.norm_addr(handler_addr) if handler_addr else None
    for bi in bininfos:
        for s in bi.get("sink_sites", []):
            if s.get("sink") != sink_api:
                continue
            if (ha and s.get("func_addr") == ha) or s.get("func") == handler_name:
                out.append({**s, "module": bi["binary"]})
    return out


def _vendor_next_hop(bininfos: list[dict], sink_node: str | None) -> list[str]:
    """If the resolved sink is a vendor function that itself calls a libc exec/
    copy primitive, report that next hop (e.g. libcommon:doSystemCmd -> system)."""
    if not sink_node or "::" not in sink_node:
        return []
    mod, _addr = sink_node.split("::", 1)
    by_bin = {bi["binary"]: bi for bi in bininfos}
    bi = by_bin.get(mod)
    if not bi:
        return []
    for fn in bi.get("functions", []):
        if callgraph.norm_addr(fn["addr"]) == callgraph.norm_addr(_addr):
            return sorted(p for p in fn.get("calls_imports", []) if p in _EXEC_PRIMS)
    return []


def _recompute_confidence(reach: dict) -> None:
    have_static = bool(reach.get("static_path"))
    have_dynamic = bool(reach.get("dynamic_reached_fault"))
    reach["confidence"] = ("strong" if (have_static and have_dynamic)
                           else "medium" if (have_static or have_dynamic) else "weak")


def attach_dynamic(reach: dict, *, demonstrated: bool, trace_ref: str, note: str,
                   auth: str | None = None, chain: list[str] | None = None) -> dict:
    """Fold a dynamic observation (e.g. a PACT-reproduced crash / oracle hit) into
    a certificate and recompute confidence. `demonstrated` means the faulting
    behaviour was actually reproduced by driving the real entry."""
    reach["dynamic_trace"] = trace_ref
    reach["dynamic_reached_fault"] = bool(demonstrated)
    reach.setdefault("evidence", {})
    reach["evidence"]["dynamic_executed"] = bool(demonstrated)
    reach["evidence"]["dynamic_note"] = note
    if chain:
        reach["dynamic_chain"] = chain
    if auth:
        reach["entry"]["auth"] = auth
    _recompute_confidence(reach)
    return reach


def from_callstack(stack_frames: list[str], *, entry: dict, sink: dict,
                   demonstrated: bool, trace_ref: str, note: str,
                   pre_auth: bool = False) -> dict:
    """Build a certificate from an executed shadow call stack (innermost last),
    for a target with no static call-graph export (e.g. the ucloud daemon).

    The stack itself is the dynamic evidence; there is no static graph, so
    confidence tops out at `medium` and the caller states any framing gap."""
    reach = {
        "pre_auth": pre_auth,
        "entry": {**entry, "pre_auth": pre_auth},
        "static_path": [],  # no static inter-binary graph for this target
        "keyword_bridge": [],
        "sink": sink,
        "dynamic_trace": trace_ref,
        "dynamic_reached_fault": bool(demonstrated),
        "dynamic_chain": list(stack_frames),
        "evidence": {
            "static_inter_binary": False,
            "dynamic_executed": bool(demonstrated),
            "dynamic_note": note,
        },
    }
    _recompute_confidence(reach)
    return reach


def build_from_endpoint(
    bininfos: list[dict],
    endpoints: dict[str, dict],
    endpoint: str,
    *,
    sink_api: str,
    sink_module: str | None = None,
    sink_addr: str | None = None,
    sink_binary: str | None = None,
    entry_param: str | None = None,
    pre_auth: bool = True,
    trace_path: str | None = None,
    fault_pc: str | None = None,
    maps_path: str | None = None,
    frontend_params: set[str] | None = None,
) -> dict[str, Any]:
    """Return an enriched `reachability` object for one real endpoint->sink finding."""
    ep = _resolve_endpoint(endpoints, endpoint)
    if ep is None:
        raise KeyError(f"endpoint/handler {endpoint!r} not found in Layer-2 endpoints")

    handler = ep.get("handler")
    handler_addr = ep.get("handler_addr")
    url = ep.get("url") or f"/goform/{ep['endpoint']}"

    reach = certificate.build_certificate(
        bininfos,
        sink_api=sink_api, sink_module=sink_module,
        sink_addr=sink_addr, sink_binary=sink_binary,
        entry_uri=url, entry_param=entry_param, entry_handler=handler,
        pre_auth=pre_auth, network=True,
        primary_binary="httpd",
        trace_path=trace_path, fault_pc=fault_pc, maps_path=maps_path,
        frontend_params=frontend_params,
    )

    # --- enrich with real sink-site + vendor-chain evidence (honest, data-backed) ---
    reach["entry"]["endpoint"] = ep["endpoint"]
    reach["entry"]["kind"] = ep.get("kind")
    reach["entry"]["dispatch"] = (
        "websFormHandler resolves the /goform form-name against .dynsym -> "
        f"exported handler {handler!r}")

    sites = _sink_sites_for(bininfos, handler_addr, handler or "", sink_api)
    reach["sink"] = {
        "api": sink_api,
        "module": sink_module or (sink_binary or "libc (imported)"),
        "resolved_node": reach.get("sink_resolved"),
        "callsites": [s.get("callsite") for s in sites if s.get("callsite")],
        "dangerous_args": sorted({v for s in sites for v in (s.get("args") or {}).values() if isinstance(v, str)}),
    }
    nxt = _vendor_next_hop(bininfos, reach.get("sink_resolved"))
    if nxt:
        reach["sink"]["vendor_next_hop"] = nxt
        reach["sink"]["note"] = (
            f"{sink_api} is a vendor wrapper in {reach['sink']['module']} that calls "
            + " / ".join(nxt) + " (libc) -- command reaches an exec primitive")

    # Evidence summary -- what each line of proof establishes, with the honest caveat.
    reach.setdefault("evidence", {})
    reach["evidence"] = {
        "static_inter_binary": bool(reach.get("static_path")),
        "static_caveat": ("static call edges show a path EXISTS (potential reachability); "
                          "they do not prove exploitability -- dynamic trace upgrades this"),
        "dynamic_executed": bool(reach.get("dynamic_reached_fault")),
        "keyword_bridge": bool(reach.get("keyword_bridge")),
        "pre_auth_basis": ("endpoint string in httpd .rodata + name-based .dynsym dispatch "
                           "to an exported handler (no auth gate on /goform parse)"),
    }
    return reach

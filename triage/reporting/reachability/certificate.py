"""Assemble the reachability certificate -- the exact `reachability` object that
dispatch_triage consumes .

Combines three independent lines of evidence:
  1. static inter-binary path   (callgraph.py)   -- the plumbing exists
  2. dynamic executed chain      (trace.py)       -- it actually happened
  3. SaTC keyword bridge         (keyword_bridge) -- the socket hop is real

Host-side Python 3, stdlib only.
"""
from __future__ import annotations

from typing import Any

from . import callgraph, trace as trace_mod, keyword_bridge


def build_certificate(
    bininfos: list[dict],
    *,
    sink_api: str | None = None,
    sink_module: str | None = None,
    sink_addr: str | None = None,
    sink_binary: str | None = None,
    entry_uri: str | None = None,
    entry_param: str | None = None,
    entry_handler: str | None = None,
    pre_auth: bool = True,
    network: bool = True,
    primary_binary: str | None = None,
    trace_path: str | None = None,
    fault_pc: str | None = None,
    maps_path: str | None = None,
    frontend_params: set[str] | None = None,
) -> dict[str, Any]:
    g = callgraph.build(bininfos)
    all_entries = callgraph.entry_nodes(g)
    entries = callgraph.anchor_entries(
        g, entry_uri=entry_uri, entry_handler=entry_handler, entry_param=entry_param)
    sink = callgraph.resolve_sink(
        g, sink_module=sink_module, sink_api=sink_api,
        sink_addr=sink_addr, sink_binary=sink_binary)

    static_path_nodes = callgraph.shortest_path(g, entries, sink) if sink else None
    if not static_path_nodes and sink and entries != all_entries:
        static_path_nodes = callgraph.shortest_path(g, all_entries, sink)
    static_path = callgraph.render_path(g, static_path_nodes) if static_path_nodes else []

    dynamic = None
    dyn_funcs_keys: list[str] = []
    if trace_path:
        chain = trace_mod.executed_chain(
            trace_path, bininfos, primary_binary=primary_binary,
            fault_pc=fault_pc, maps_path=maps_path)
        dynamic = {
            "trace_file": trace_path,
            "executed_chain": trace_mod.render_chain(chain),
            "reached_fault": chain["reached_fault"],
        }
        dyn_funcs_keys = [f"{f['binary']}::{f['addr']}" for f in chain["functions"]]

    kb = {"shared": [], "detail": {}}
    if frontend_params:
        near = dyn_funcs_keys or static_path_nodes or None
        kb = keyword_bridge.bridge(frontend_params, bininfos, near_funcs=near)

    # Confidence: static path OR dynamic reach is the floor; both + bridge is strong.
    have_static = bool(static_path)
    have_dynamic = bool(dynamic and dynamic["reached_fault"])
    if have_dynamic and have_static:
        confidence = "strong"
    elif have_dynamic or have_static:
        confidence = "medium"
    else:
        confidence = "weak"

    reachability: dict[str, Any] = {
        "pre_auth": pre_auth,
        "entry": {
            "uri": entry_uri,
            "param": entry_param,
            "network": network,
            "pre_auth": pre_auth,
        },
        "static_path": static_path,
        "keyword_bridge": kb["shared"],
        "confidence": confidence,
        "entry_candidates": entries,
        "sink_resolved": sink,
    }
    if entry_handler:
        reachability["entry"]["handler"] = entry_handler
    if dynamic:
        reachability["dynamic_trace"] = dynamic["trace_file"]
        reachability["dynamic_chain"] = dynamic["executed_chain"]
        reachability["dynamic_reached_fault"] = dynamic["reached_fault"]

    return reachability

"""Stitch per-binary Ghidra exports into one inter-binary call graph and search
for an entry -> sink path. Host-side Python 3, stdlib only.

Node identity: "<binary>::<addr>" for a function. Edges:
  - intra-binary: caller.addr -> callee.addr  (from function['calls'])
  - inter-binary: caller.addr -> "<lib>::<exported addr of symbol>"
                  (from function['calls_imports'], resolved against every
                   other binary's exports)

This is what makes the reachability "inter-binary": the path legally crosses
ELF boundaries via the PLT import -> exported-symbol resolution.
"""
from __future__ import annotations

import glob
import json
import os
from collections import deque
from typing import Any

INPUT_APIS = {
    "recv", "recvfrom", "read", "fread", "accept", "accept4",
    "FCGI_Accept", "FCGI_getenv", "FCGI_fread", "getenv",
    "websGetVar", "webGetVar", "websFormHandler", "websReadEvent",
    "GetValue", "GetCfmValue", "GetUrlValue", "GetIniFileValue",
    "fcgi_accept",
}


def norm_addr(addr: Any) -> str:
    """Normalize a hex/int address to canonical lowercase '0x%08x'."""
    if addr is None:
        return ""
    if isinstance(addr, int):
        return f"0x{addr:08x}"
    s = str(addr).strip()
    try:
        return f"0x{int(s, 16):08x}"
    except ValueError:
        return s


class Graph:
    def __init__(self) -> None:
        self.bins: dict[str, dict] = {}            # binary -> bininfo
        self.func: dict[str, dict] = {}            # node key -> function dict
        self.edges: dict[str, set[str]] = {}       # node key -> set(node key)
        self.exports: dict[str, list[tuple[str, str]]] = {}  # symbol -> [(binary, addr)]

    def key(self, binary: str, addr: str) -> str:
        return f"{binary}::{norm_addr(addr)}"


def load_bininfos(path: str) -> list[dict]:
    """Accept a directory of bininfo.*.json, a glob, or a single file."""
    if os.path.isdir(path):
        files = sorted(glob.glob(os.path.join(path, "bininfo.*.json")))
    elif any(c in path for c in "*?["):
        files = sorted(glob.glob(path))
    else:
        files = [path]
    out = []
    for f in files:
        with open(f, "r", encoding="utf-8") as fh:
            out.append(json.load(fh))
    if not out:
        raise FileNotFoundError(f"no bininfo JSON found at {path!r}")
    return out


def build(bininfos: list[dict]) -> Graph:
    g = Graph()
    for bi in bininfos:
        b = bi["binary"]
        g.bins[b] = bi
        for sym, addr in (bi.get("exports") or {}).items():
            g.exports.setdefault(sym, []).append((b, norm_addr(addr)))
    for bi in bininfos:
        b = bi["binary"]
        for fn in bi.get("functions", []):
            naddr = norm_addr(fn["addr"])
            node = g.key(b, naddr)
            g.func[node] = {**fn, "addr": naddr, "binary": b}
            g.edges.setdefault(node, set())
    # now wire edges (needs all exports known first)
    for bi in bininfos:
        b = bi["binary"]
        for fn in bi.get("functions", []):
            node = g.key(b, fn["addr"])
            for callee_addr in fn.get("calls", []):
                tgt = g.key(b, callee_addr)
                if tgt in g.func:
                    g.edges[node].add(tgt)
            for sym in fn.get("calls_imports", []):
                for (lib, addr) in g.exports.get(sym, []):
                    tgt = g.key(lib, addr)
                    if tgt in g.func:
                        g.edges[node].add(tgt)
    return g


def entry_nodes(g: Graph) -> list[str]:
    """Functions that touch an attacker-input API = reachable entry points."""
    out = []
    for node, fn in g.func.items():
        if set(fn.get("calls_imports", [])) & INPUT_APIS:
            out.append(node)
    return sorted(out)


def anchor_entries(g: Graph, *, entry_uri: str | None = None,
                   entry_handler: str | None = None,
                   entry_param: str | None = None) -> list[str]:
    """Return specific handler/entry nodes matching entry metadata, else all entry_nodes."""
    all_entries = entry_nodes(g)
    if not (entry_uri or entry_handler):
        return all_entries

    matched = []
    uri_tail = entry_uri.rstrip("/").split("/")[-1] if entry_uri else ""
    uri_stem = uri_tail.removeprefix("Set").removesuffix("Cfg") if uri_tail else ""
    for node, fn in g.func.items():
        name = fn.get("name", "")
        strings = fn.get("strings", [])
        if entry_handler and (name == entry_handler or entry_handler in name):
            matched.append(node)
            continue
        if uri_tail and (
            name == f"form{uri_tail}"
            or name == f"asp{uri_tail}"
            or (len(uri_stem) >= 4 and uri_stem.lower() in name.lower() and name.startswith(("form", "asp")))
            or any(uri_tail in s for s in strings)
        ):
            matched.append(node)
    if matched:
        return sorted(set(matched))
    if entry_param:
        by_param = [n for n in all_entries if entry_param in g.func[n].get("strings", [])]
        if by_param:
            return sorted(by_param)
    return all_entries


def resolve_sink(g: Graph, *, sink_module: str | None = None,
                 sink_api: str | None = None, sink_addr: str | None = None,
                 sink_binary: str | None = None) -> str | None:
    """Return the node key for the sink, by (binary, addr) or (module, exported api)."""
    if sink_binary and sink_addr:
        naddr = norm_addr(sink_addr)
        k = g.key(sink_binary, naddr)
        if k in g.func:
            return k
        # Contain-check when sink_addr is inside a function body (not its entry).
        try:
            target_int = int(naddr, 16)
        except ValueError:
            target_int = None
        if target_int is not None:
            best_node = None
            best_start = -1
            for node, fn in g.func.items():
                if fn.get("binary") != sink_binary:
                    continue
                try:
                    start = int(fn["addr"], 16)
                except ValueError:
                    continue
                size = fn.get("size")
                if size and start <= target_int < start + int(size):
                    return node
                if start <= target_int and start > best_start:
                    best_start = start
                    best_node = node
            if best_node is not None:
                return best_node
    if sink_api:
        cands = g.exports.get(sink_api, [])
        if sink_module:
            cands = [c for c in cands if c[0] == sink_module] or cands
        if cands:
            return g.key(cands[0][0], cands[0][1])
        # Fallback: wire an external sink node from callers that import sink_api.
        ext_mod = sink_module or "external"
        ext_node = f"{ext_mod}::{sink_api}"
        callers = [n for n, fn in g.func.items() if sink_api in fn.get("calls_imports", [])]
        if callers:
            g.func.setdefault(ext_node, {
                "addr": sink_api, "name": sink_api, "binary": ext_mod,
                "calls": [], "calls_imports": [], "strings": [],
            })
            g.edges.setdefault(ext_node, set())
            for caller in callers:
                g.edges.setdefault(caller, set()).add(ext_node)
            return ext_node
    return None


def shortest_path(g: Graph, sources: list[str], target: str) -> list[str] | None:
    """BFS over the stitched graph from any source to the target node."""
    if target is None or target not in g.func:
        return None
    seen = set(sources)
    q: deque[list[str]] = deque([[s] for s in sources])
    while q:
        path = q.popleft()
        last = path[-1]
        if last == target:
            return path
        for nxt in sorted(g.edges.get(last, ())):
            if nxt not in seen:
                seen.add(nxt)
                q.append(path + [nxt])
    return None


def render_path(g: Graph, path: list[str]) -> list[str]:
    """Human-readable static_path lines for the certificate / report."""
    lines = []
    for node in path:
        fn = g.func.get(node, {})
        b = fn.get("binary", node.split("::")[0])
        addr = fn.get("addr", node.split("::")[-1])
        name = fn.get("name", "")
        label = f"{b}: {name} @ {addr}".rstrip()
        apis = fn.get("calls_imports", [])
        hot = [a for a in apis if a in INPUT_APIS]
        if hot:
            label += f"  [input: {', '.join(hot)}]"
        lines.append(label)
    return lines

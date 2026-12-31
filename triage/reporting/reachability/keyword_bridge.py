"""SaTC-style frontend/backend keyword bridge. Host-side Python 3, stdlib only.

A call graph cannot cross the socket between nginx and the FastCGI backend.
SaTC's insight (USENIX Security 2021): a parameter name that appears in the
web front end AND is referenced by the backend binary is evidence the
network-facing request routes to that backend code. We automate both halves.

- extract_frontend_params(webroot): scan webroot_ro JS/HTML for parameter names.
- bridge(params, bininfos, near_addr): intersect frontend params with strings
  referenced by backend functions, optionally weighting those near the sink.
"""
from __future__ import annotations

import os
import re
from typing import Any

# name=...  / "name"  / getElementById('name') / &name= / {name: ...} / "list=" / $("#mac").val()
_PARAM_PATTERNS = [
    re.compile(r"[?&]([A-Za-z_][A-Za-z0-9_.-]{1,40})="),
    re.compile(r"""['"][?&]?([A-Za-z_][A-Za-z0-9_.-]{1,40})=['"]"""),
    re.compile(r"""name\s*[:=]\s*['"]([A-Za-z_][A-Za-z0-9_.-]{1,40})['"]"""),
    re.compile(r"""getElementById\(\s*['"]([A-Za-z_][A-Za-z0-9_.-]{1,40})['"]"""),
    re.compile(r"""\$\(\s*['"]#([A-Za-z_][A-Za-z0-9_.-]{1,40})['"]\s*\)\.val\("""),
    re.compile(r"""['"]([A-Za-z_][A-Za-z0-9_.-]{1,40})['"]\s*:\s*"""),
]

_STOP = {"function", "return", "value", "length", "this", "null", "true",
         "false", "var", "let", "const", "undefined", "type", "class", "id"}


def extract_frontend_params(webroot: str, exts=(".js", ".html", ".htm", ".asp")) -> set[str]:
    found: set[str] = set()
    for root, _dirs, files in os.walk(webroot):
        for fn in files:
            if not fn.lower().endswith(exts):
                continue
            path = os.path.join(root, fn)
            try:
                with open(path, "r", encoding="utf-8", errors="replace") as fh:
                    text = fh.read()
            except OSError:
                continue
            for pat in _PARAM_PATTERNS:
                for m in pat.findall(text):
                    if m.lower() not in _STOP and len(m) > 1:
                        found.add(m)
    return found


def _backend_strings(bininfos: list[dict], near_addr: str | None = None) -> dict[str, list[str]]:
    """string -> [function addr(s) that reference it]; optionally only near a sink."""
    out: dict[str, list[str]] = {}
    for bi in bininfos:
        for fn in bi.get("functions", []):
            for s in fn.get("strings", []):
                out.setdefault(s, []).append(f"{bi['binary']}::{fn['addr']}")
    return out


def bridge(params: set[str], bininfos: list[dict], *,
           near_funcs: list[str] | None = None) -> dict[str, Any]:
    """Return {shared:[...], detail:{param:[funcs]}}. 'shared' = params the
    backend also references (reachability evidence across the socket)."""
    back = _backend_strings(bininfos)
    shared = {}
    for p in params:
        if p in back:
            funcs = back[p]
            if near_funcs:
                boosted = [f for f in funcs if f in set(near_funcs)]
                funcs = boosted or funcs
            shared[p] = sorted(set(funcs))
    return {"shared": sorted(shared), "detail": shared}

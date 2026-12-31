"""Bridge to the UNTOUCHABLE top-level ``harness/classify`` (CWE classifier).

the report package ships reachability and csaf
and gets its CWE + CVSS classification from the existing ``harness/classify``
package, which is never copied or modified -- it is imported in place.

This module adds ``harness/classify`` to ``sys.path`` (that package does a bare
``import cvss31`` on its sibling) and adapts its row-level output
(``classify_row``) into the ``(cls, cvss)`` shape the report package consumes.
"""
from __future__ import annotations

import os
import sys
from typing import Any

from csaf.cwe_names import cwe_name

_HERE = os.path.dirname(os.path.abspath(__file__))
_ROOT = os.path.normpath(os.path.join(_HERE, ".."))
HARNESS_CLASSIFY_DIR = os.path.join(_ROOT, "harness", "classify")


def _load():
    if not os.path.isdir(HARNESS_CLASSIFY_DIR):
        raise FileNotFoundError(
            f"top-level harness/classify not found at {HARNESS_CLASSIFY_DIR!r}; "
            "harness V3.0 depends on it (do not copy it -- keep it in place)")
    if HARNESS_CLASSIFY_DIR not in sys.path:
        sys.path.insert(0, HARNESS_CLASSIFY_DIR)
    import classify as _hc  # noqa: E402  (the untouchable #4 package)
    return _hc


_hc = None


def _hc_mod():
    global _hc
    if _hc is None:
        _hc = _load()
    return _hc


def _vector_metrics(vector: str | None) -> dict[str, str]:
    """'CVSS:3.1/AV:N/AC:L/...' -> {'AV':'N','AC':'L',...}."""
    if not vector:
        return {}
    out = {}
    for part in vector.split("/"):
        if ":" in part and not part.startswith("CVSS"):
            k, v = part.split(":", 1)
            out[k] = v
    return out


def classify_row(row: dict) -> dict[str, Any]:
    """Classify one evidence row with harness/classify and adapt the result.

    Returns {cls, cvss, raw} where `cls`/`cvss` are the exact shapes the report package
    (csaf.report / .csaf) consumes; `cvss` is None when the #4
    classifier emits no score (abstain / low confidence / unknown entry)."""
    res = _hc_mod().classify_row(row)
    cwe = res["classification"]["cwe"]
    cls = {
        "cwe": cwe,
        "name": cwe_name(cwe),
        "rationale": (res["classification"]["rationale"]
                      + f"  [harness/classify {res['rule_id']}, {res['confidence']} confidence"
                      + (f"; {res['provenance']}" if res.get("provenance") else "") + "]"),
        "needs_analyst_review": res.get("confidence") != "high",
        "impact_hint": {},
        "confidence": res.get("confidence"),
        "cwe_any_of": res.get("cwe_any_of"),
        "rule_id": res.get("rule_id"),
        "entry_point": res.get("entry_point"),
        "provenance": res.get("provenance"),
    }
    sev = res.get("severity") or {}
    cvss = None
    if sev.get("base_score") is not None:
        cvss = {
            "cvss_version": sev.get("cvss_version") or "3.1",
            "vector": sev.get("vector"),
            "base_score": sev.get("base_score"),
            "severity": sev.get("severity"),
            "metrics": _vector_metrics(sev.get("vector")),
        }
    return {"cls": cls, "cvss": cvss, "raw": res}


def rules_markdown() -> str:
    """Pass through the #4 rule table (handy for the report appendix)."""
    return _hc_mod().rules_markdown()

#!/usr/bin/env python3
"""
Offline CVSS v3.1 base-score calculator.

Implements the base-metric equations from the FIRST CVSS v3.1 specification
(https://www.first.org/cvss/v3.1/specification-document, section 7.1) exactly,
including the official Roundup() procedure. No network, no third-party library.

Use `score_vector("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H")` to get the
numeric base score, and `severity(score)` for the qualitative band.

Validated against expected/cvss_checks.json (14 reference vectors) by selftest.py.
"""
from __future__ import annotations
import math

# --- Base metric weights (CVSS v3.1 spec, section 7.4) -----------------------
AV = {"N": 0.85, "A": 0.62, "L": 0.55, "P": 0.20}
AC = {"L": 0.77, "H": 0.44}
UI = {"N": 0.85, "R": 0.62}
# Privileges Required depends on Scope.
PR_UNCHANGED = {"N": 0.85, "L": 0.62, "H": 0.27}
PR_CHANGED   = {"N": 0.85, "L": 0.68, "H": 0.50}  # higher when scope changes
CIA = {"H": 0.56, "L": 0.22, "N": 0.00}

METRIC_ORDER = ["AV", "AC", "PR", "UI", "S", "C", "I", "A"]


def roundup(value: float) -> float:
    """Official CVSS v3.1 Roundup: round up to one decimal, float-safe.

    Mirrors the reference JavaScript in Appendix A of the spec:
    multiply by 100000, and if it is not an exact multiple of 10000 round the
    tenths digit up. This avoids binary-float artefacts like 7.0500000001.
    """
    int_input = round(value * 100000)
    if int_input % 10000 == 0:
        return int_input / 100000.0
    return (math.floor(int_input / 10000.0) + 1) / 10.0


def parse_vector(vector: str) -> dict:
    """Parse a 'CVSS:3.1/AV:N/.../A:H' string into {metric: value}. Prefix optional."""
    parts = [p for p in vector.strip().split("/") if p]
    if parts and parts[0].upper().startswith("CVSS:"):
        parts = parts[1:]
    metrics = {}
    for p in parts:
        k, _, v = p.partition(":")
        metrics[k.strip().upper()] = v.strip().upper()
    missing = [m for m in METRIC_ORDER if m not in metrics]
    if missing:
        raise ValueError(f"vector missing base metrics: {missing} in {vector!r}")
    return metrics


def score_metrics(m: dict) -> float:
    """Compute the CVSS v3.1 base score from a parsed metric dict."""
    scope_changed = (m["S"] == "C")

    iss = 1 - (1 - CIA[m["C"]]) * (1 - CIA[m["I"]]) * (1 - CIA[m["A"]])
    if not scope_changed:
        impact = 6.42 * iss
    else:
        impact = 7.52 * (iss - 0.029) - 3.25 * (iss - 0.02) ** 15

    pr = (PR_CHANGED if scope_changed else PR_UNCHANGED)[m["PR"]]
    exploitability = 8.22 * AV[m["AV"]] * AC[m["AC"]] * pr * UI[m["UI"]]

    if impact <= 0:
        return 0.0
    if not scope_changed:
        return roundup(min(impact + exploitability, 10))
    return roundup(min(1.08 * (impact + exploitability), 10))


def score_vector(vector: str) -> float:
    return score_metrics(parse_vector(vector))


def severity(score: float) -> str:
    """CVSS v3.1 qualitative severity rating scale (spec section 5)."""
    if score == 0.0:
        return "None"
    if score < 4.0:
        return "Low"
    if score < 7.0:
        return "Medium"
    if score < 9.0:
        return "High"
    return "Critical"


def build_vector(metrics: dict) -> str:
    """Render {metric: value} back into the canonical 'CVSS:3.1/...' string."""
    return "CVSS:3.1/" + "/".join(f"{k}:{metrics[k]}" for k in METRIC_ORDER)


if __name__ == "__main__":
    import sys
    for v in sys.argv[1:]:
        s = score_vector(v)
        print(f"{v}\t{s}\t{severity(s)}")

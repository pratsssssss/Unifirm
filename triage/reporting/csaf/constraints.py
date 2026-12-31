"""Generate the one-page Constraints Declaration (C1-C7) stub.

A required deliverable; folding it into the same reporting engine is free
efficiency. Fields come from a small declaration-JSON filled in once
(tool versions, baseline numbers, hardware). Unfilled lines are marked TODO so
nothing silently ships blank.
"""
from __future__ import annotations

CONSTRAINTS = [
    ("C1", "Genuine novelty",
     "novelty_statement", "State the new core idea and why prior art does not cover it."),
    ("C2", "Better than state of the art",
     "baseline_result", "Named baseline + measured axis + quantified win on the same target."),
    ("C3", "Commodity footprint",
     "footprint", "execs/sec, memory, time-to-first-finding on the single declared workstation."),
    ("C4", "Sovereign and offline",
     "offline_command", "The exact offline run command; firmware never leaves the host."),
    ("C5", "No source, no silicon",
     "no_source_note", "Confirm firmware-image-only; no source, symbols, or device used."),
    ("C6", "Evidence over crashes",
     "evidence_note", "Pinned minimal input + dedup + CWE + reachability per finding."),
    ("C7", "Authorized and defensive",
     "authorization", "Authorized image only; coordinated disclosure; no weaponization/scanning."),
]


def render_markdown(decl: dict) -> str:
    hw = decl.get("hardware", "TODO: CPU model, cores, RAM (from lscpu/free -h)")
    lines = ["# Constraints Declaration (C1–C7)\n",
             f"**Hardware declared:** {hw}\n",
             "| # | Constraint | Evidence |",
             "|---|---|---|"]
    for cid, name, key, hint in CONSTRAINTS:
        val = decl.get(key)
        cell = val if val else f"_TODO: {hint}_"
        cell = str(cell).replace("\n", " ").replace("|", "\\|")
        lines.append(f"| {cid} | {name} | {cell} |")
    lines.append("\nOne line of evidence per constraint; replace every TODO before submission.\n")
    return "\n".join(lines)

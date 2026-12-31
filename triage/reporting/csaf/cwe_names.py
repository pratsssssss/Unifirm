"""CWE id -> human name (public MITRE CWE taxonomy; display data only).

Local to the report package so it has no dependency on the CWE classifier:
the authoritative CWE *label* is decided by the untouchable top-level
``harness/classify`` (#4); this map only turns an id into a readable name for the
advisory. Covers every CWE id that harness/classify can emit, plus the common
memory-safety classes.
"""
from __future__ import annotations

CWE_NAMES = {
    "CWE-78": "Improper Neutralization of Special Elements used in an OS Command ('OS Command Injection')",
    "CWE-119": "Improper Restriction of Operations within the Bounds of a Memory Buffer",
    "CWE-120": "Buffer Copy without Checking Size of Input ('Classic Buffer Overflow')",
    "CWE-121": "Stack-based Buffer Overflow",
    "CWE-122": "Heap-based Buffer Overflow",
    "CWE-125": "Out-of-bounds Read",
    "CWE-126": "Buffer Over-read",
    "CWE-134": "Use of Externally-Controlled Format String",
    "CWE-369": "Divide By Zero",
    "CWE-400": "Uncontrolled Resource Consumption",
    "CWE-415": "Double Free",
    "CWE-416": "Use After Free",
    "CWE-476": "NULL Pointer Dereference",
    "CWE-674": "Uncontrolled Recursion",
    "CWE-787": "Out-of-bounds Write",
    "CWE-835": "Loop with Unreachable Exit Condition ('Infinite Loop')",
    "CWE-787-UNSPEC": "Memory Corruption (unspecified write)",
}


def cwe_name(cwe: str) -> str:
    """Readable name for a CWE id; falls back to the id itself if unknown."""
    if not cwe:
        return "Unspecified"
    return CWE_NAMES.get(cwe, CWE_NAMES.get(cwe.split("/")[0].strip(), cwe))

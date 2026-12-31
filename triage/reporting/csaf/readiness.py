"""Evidence checks for a disclosure package.

These checks do not decide whether a vulnerability is real. They flag missing
or inconsistent source evidence so a generated draft is not mistaken for a
sendable advisory.
"""
from __future__ import annotations

import hashlib
import re
from pathlib import Path
from typing import Any


_SHA256 = re.compile(r"^[0-9a-fA-F]{64}$")
_PLACEHOLDER = re.compile(r"(replace_with|unknown|todo|example\.(invalid|com|org|net)|\?{1,})", re.I)


def is_real_value(value: Any) -> bool:
    return isinstance(value, str) and bool(value.strip()) and not _PLACEHOLDER.search(value)


def decode_poc(finding: dict) -> bytes | None:
    value = (finding.get("input", {}) or {}).get("bytes_hex")
    if not isinstance(value, str) or not value.strip():
        return None
    try:
        return bytes.fromhex(value)
    except ValueError:
        return None


def resolve_trace(finding: dict, root: str | Path | None = None) -> Path | None:
    value = ((finding.get("reachability", {}) or {}).get("dynamic_trace"))
    if not is_real_value(value):
        return None
    path = Path(value)
    if path.is_absolute():
        return path if path.is_file() else None
    base = (Path(root) if root is not None else Path.cwd()).resolve()
    try:
        candidate = (base / path).resolve(strict=True)
        candidate.relative_to(base)
    except (OSError, ValueError):
        return None
    return candidate if candidate.is_file() else None


def evaluate(finding: dict, *, root: str | Path | None = None,
             poc_bytes: bytes | None = None) -> dict[str, Any]:
    """Return deterministic send-preparation checks and any missing items."""
    target = finding.get("target", {}) or {}
    inp = finding.get("input", {}) or {}
    root_cause = finding.get("root_cause", {}) or {}
    reach = finding.get("reachability", {}) or {}
    repro = finding.get("repro", {}) or {}
    disclosure = finding.get("disclosure", {}) or {}
    impact = finding.get("impact", {}) or {}
    blockers: list[str] = []

    for label, value in (("Vendor", target.get("vendor")),
                         ("Product", target.get("product")),
                         ("Affected version", target.get("version")),
                         ("Component", target.get("binary"))):
        if not is_real_value(value):
            blockers.append(f"Record a confirmed {label.lower()} value.")

    target_hash = target.get("sha256")
    if not isinstance(target_hash, str) or not _SHA256.fullmatch(target_hash):
        blockers.append("Replace the target binary SHA-256 placeholder with its measured hash.")

    if poc_bytes is None:
        blockers.append("Provide the minimized PoC bytes as valid hexadecimal data.")
    else:
        size = inp.get("size")
        if not isinstance(size, int) or size != len(poc_bytes):
            blockers.append(f"Correct the PoC size: metadata says {size!r}, decoded bytes contain {len(poc_bytes)}.")
        digest = hashlib.sha256(poc_bytes).hexdigest()
        minimized_hash = inp.get("minimized_sha256")
        if not isinstance(minimized_hash, str) or not _SHA256.fullmatch(minimized_hash):
            blockers.append("Record the minimized PoC SHA-256.")
        elif minimized_hash.lower() != digest:
            blockers.append("The minimized PoC SHA-256 does not match bytes_hex.")
        original_hash = inp.get("sha256")
        if not isinstance(original_hash, str) or not _SHA256.fullmatch(original_hash):
            blockers.append("Record the original fuzzer-input SHA-256.")

    if not is_real_value(root_cause.get("dedup_id")):
        blockers.append("Record the root-cause deduplication identifier.")
    if not (reach.get("entry") or {}).get("uri") or not reach.get("static_path"):
        blockers.append("Add the entry point and static reachability path.")
    trace = resolve_trace(finding, root)
    if not trace:
        blockers.append("Attach the dynamic trace file referenced by the finding.")
    if reach.get("dynamic_reached_fault") is not True:
        blockers.append("Record whether the dynamic trace reached the faulting operation.")
    if not is_real_value(repro.get("command")) or not repro.get("tool_versions"):
        blockers.append("Record the exact replay command and tool versions.")
    if not is_real_value(impact.get("summary")):
        blockers.append("Add an analyst-reviewed impact summary; do not infer impact from CWE alone.")
    if not is_real_value(disclosure.get("authorization_scope")):
        blockers.append("Record the authorization and test scope for this finding.")
    if not is_real_value(disclosure.get("vendor_contact")):
        blockers.append("Add the vendor or coordinator's reporting contact before sending.")
    if not is_real_value(disclosure.get("publisher_namespace")):
        blockers.append("Replace the CSAF example publisher namespace with one controlled by the issuing team.")

    return {
        "status": "ready_for_human_review" if not blockers else "incomplete",
        "ready_for_human_review": not blockers,
        "unsent_draft": True,
        "blockers": blockers,
        "poc_sha256": hashlib.sha256(poc_bytes).hexdigest() if poc_bytes is not None else None,
        "poc_size": len(poc_bytes) if poc_bytes is not None else None,
        "dynamic_trace_found": trace is not None,
    }

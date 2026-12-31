"""Build a CSAF 2.0 security advisory document from a finding + classification.

CSAF 2.0 (OASIS) is the machine-readable advisory format CERTs consume, which
is what makes the output credibly "coordinated-disclosure-ready" rather than
just a formatted page. This emits a minimal-but-valid-shaped document; validate
against the official JSON schema before any real disclosure.

Offline, stdlib only.
"""
from __future__ import annotations

import datetime
import re
from typing import Any


def _now_iso() -> str:
    return datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _score_block(cvss: dict, product_id: str) -> dict:
    """CSAF score entry. v4.0 goes under cvss_v4, v3.x under cvss_v3."""
    key = "cvss_v4" if str(cvss["cvss_version"]).startswith("4") else "cvss_v3"
    return {
        key: {
            "version": cvss["cvss_version"],
            "vectorString": cvss["vector"],
            "baseScore": cvss["base_score"],
            "baseSeverity": cvss["severity"].upper(),
        },
        "products": [product_id],
    }


def build(finding: dict, cls: dict, cvss: dict, cvss_v4: dict | None = None,
          *, publisher: str = "UNIFIRM") -> dict[str, Any]:
    target = finding.get("target", {}) or {}
    disclosure = finding.get("disclosure", {}) or {}
    inp = finding.get("input", {}) or {}
    crash = finding.get("crash", {}) or {}
    root_cause = finding.get("root_cause", {}) or {}
    reach = finding.get("reachability", {}) or {}
    impact = finding.get("impact", {}) or {}
    product = target.get("product") or target.get("binary") or "unknown-product"
    version = target.get("version") or "unknown-version"
    vendor = target.get("vendor") or "unknown-vendor"
    product_id = "_".join(re.sub(r"[^A-Za-z0-9._-]+", "_", str(x)).strip("._-") or "unknown"
                           for x in (vendor, product, version))
    fid = finding.get("finding_id", "F-UNKNOWN")
    now = _now_iso()
    publisher_name = disclosure.get("publisher_name") or publisher
    publisher_namespace = disclosure.get("publisher_namespace") or "https://example.invalid/unifirm"
    publisher_contact = disclosure.get("publisher_contact")

    details = [
        f"Crash: {crash.get('signal', 'unknown')} ({crash.get('access', 'unknown')} access); "
        f"fault PC {crash.get('fault_pc', 'unknown')}; fault address {crash.get('fault_addr', 'unknown')}.",
        f"Root cause: {root_cause.get('sink_api', root_cause.get('sink_func', 'unknown'))}; "
        f"deduplication id {root_cause.get('dedup_id', 'unknown')}.",
    ]
    if reach.get("entry"):
        entry = reach["entry"]
        details.append(f"Reachability entry: {entry.get('uri', 'unknown')} (parameter {entry.get('param', 'unspecified')}).")
    if reach.get("static_path"):
        details.append("Static path: " + " -> ".join(reach["static_path"]))
    if reach.get("dynamic_trace"):
        details.append(f"Dynamic trace reference: {reach['dynamic_trace']}.")
    if inp.get("sha256"):
        details.append(f"Original input SHA-256: {inp['sha256']}; minimized input SHA-256: {inp.get('minimized_sha256', 'not recorded')}.")
    if impact.get("summary"):
        details.append(f"Analyst-recorded impact: {impact['summary']}")

    doc: dict[str, Any] = {
        "$schema": "https://docs.oasis-open.org/csaf/csaf/v2.0/csaf_json_schema.json",
        "document": {
            "category": "csaf_security_advisory",
            "csaf_version": "2.0",
            "title": f"{product} {version}: {cls['cwe']} ({cls['name']})",
            "lang": "en",
            "publisher": {
                "category": "coordinator",
                "name": publisher_name,
                "namespace": publisher_namespace,
                **({"contact_details": publisher_contact} if publisher_contact else {}),
            },
            "tracking": {
                "id": fid,
                "status": "draft",
                "version": "1",
                "initial_release_date": now,
                "current_release_date": now,
                "revision_history": [
                    {"number": "1", "date": now, "summary": "Automated draft from UNIFIRM triage pipeline."}
                ],
                "generator": {
                    "engine": {"name": "dispatch_triage", "version": "0.1"},
                    "date": now,
                },
            },
            "notes": [
                {
                    "category": "legal_disclaimer",
                    "text": "Defensive research finding for coordinated disclosure. "
                            "Use reproduction material only to demonstrate the reported defect "
                            "in an authorized, isolated environment. Do not run against "
                            "third-party devices.",
                }
            ],
        },
        "product_tree": {
            "branches": [
                {
                    "category": "vendor",
                    "name": vendor,
                    "branches": [
                        {
                            "category": "product_name",
                            "name": product,
                            "branches": [
                                {
                                    "category": "product_version",
                                    "name": version,
                                    "product": {
                                        "name": f"{product} {version}",
                                        "product_id": product_id,
                                    },
                                }
                            ],
                        }
                    ],
                }
            ]
        },
        "vulnerabilities": [
            {
                "title": f"{cls['cwe']}: {cls['name']}",
                "cwe": {"id": cls["cwe"].replace("-UNSPEC", ""), "name": cls["name"]},
                "notes": [
                    {"category": "description", "text": cls["rationale"]},
                    {"category": "details", "text": " ".join(details)},
                ],
                "product_status": {"known_affected": [product_id]},
                "scores": [_score_block(c, product_id)
                           for c in (cvss, cvss_v4) if c],
                "remediations": [
                    {
                        "category": "vendor_fix",
                        "details": _suggested_fix(finding, cls),
                        "product_ids": [product_id],
                    }
                ],
            }
        ],
    }
    cve_id = disclosure.get("cve_id")
    if isinstance(cve_id, str) and re.fullmatch(r"CVE-\d{4}-\d{4,}", cve_id):
        doc["vulnerabilities"][0]["cve"] = cve_id
    return doc


def _suggested_fix(finding: dict, cls: dict) -> str:
    rc = finding.get("root_cause", {}) or {}
    sink = rc.get("sink_api") or rc.get("sink_func")
    loc = rc.get("sink_addr") or rc.get("module")
    cwe = cls["cwe"]
    if cwe == "CWE-78":
        return ("Do not pass attacker-controlled input to a command interpreter. "
                "Use an allow-list and argument-vector exec (no shell).")
    if cwe in ("CWE-121", "CWE-122", "CWE-787"):
        base = "Replace the unbounded copy with a length-checked operation and validate input length before the copy"
        if sink:
            base += f" (sink `{sink}`"
            base += f" at `{loc}`)." if loc else ")."
        else:
            base += "."
        return base
    if cwe == "CWE-476":
        return "Check the pointer for NULL before dereferencing; handle the parse-failure path."
    if cwe in ("CWE-400", "CWE-835"):
        return "Bound the loop/allocation by a validated length and reject oversized or malformed input early."
    return "Validate and bound the affected input before use."

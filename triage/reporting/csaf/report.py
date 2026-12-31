"""Render a human-readable coordinated-disclosure report (Markdown).

Deterministic classification, scoring, and evidence fields are injected from
the finding record. Missing evidence is shown explicitly in the report.
"""
from __future__ import annotations

import textwrap


def _hexdump(hex_str: str, width: int = 16, max_bytes: int = 256) -> str:
    try:
        data = bytes.fromhex(hex_str)
    except (ValueError, TypeError):
        return "(no valid hex input bytes recorded)"
    truncated = len(data) > max_bytes
    data = data[:max_bytes]
    lines = []
    for off in range(0, len(data), width):
        chunk = data[off : off + width]
        hexs = " ".join(f"{b:02x}" for b in chunk)
        ascii_ = "".join(chr(b) if 32 <= b < 127 else "." for b in chunk)
        lines.append(f"{off:08x}  {hexs:<{width*3}}  {ascii_}")
    if truncated:
        lines.append("...  (truncated; raw attachment contains all bytes)")
    return "\n".join(lines)


def _reach_block(finding: dict, trace_filename: str | None = None) -> str:
    reach = finding.get("reachability", {}) or {}
    entry = reach.get("entry", {}) or {}
    out = []
    if entry:
        uri = entry.get("uri")
        if uri:
            out.append(f"- **Entry point:** `{uri}`"
                       + (f"  (param `{entry.get('param')}`)" if entry.get("param") else ""))
        elif entry.get("listener"):
            out.append(f"- **Network entry (listener):** {entry['listener']}")
        elif entry.get("component"):
            out.append(f"- **Entry component:** `{entry['component']}`")
        pre_auth = entry.get("pre_auth") if "pre_auth" in entry else reach.get("pre_auth")
        if entry.get("auth") == "post-auth" or reach.get("auth") == "post-auth" or pre_auth is False:
            out.append("- **Authentication:** session required (recorded as post-auth).")
        elif entry.get("auth") == "pre-auth" or reach.get("auth") == "pre-auth" or pre_auth is True:
            out.append("- **Authentication:** none required (recorded as pre-auth).")
    conf = reach.get("confidence")
    if conf:
        tier = f" (PACT tier {reach['pact_tier']})" if reach.get("pact_tier") else ""
        out.append(f"- **Reachability confidence:** {conf}{tier} — "
                   + {"strong": "static inter-binary path **and** reproduced execution agree",
                      "medium": "one evidence line (static path or reproduced execution)",
                      "weak": "the bug is reproduced, but an attacker-controlled path to the sink is not demonstrated",
                      }.get(conf, ""))
    path = reach.get("static_path") or []
    if path:
        out.append("- **Static inter-binary path:**")
        out.append("  ```\n  " + "\n  -> ".join(path) + "\n  ```")
    sink = reach.get("sink") or {}
    if sink.get("vendor_next_hop"):
        out.append(f"- **Sink next hop:** `{sink.get('api')}` → "
                   + " / ".join(f"`{p}`" for p in sink["vendor_next_hop"]) + " (libc)")
    if reach.get("dynamic_trace"):
        trace = trace_filename or reach["dynamic_trace"]
        qualifier = "Dynamic trace (fault reached)" if reach.get("dynamic_reached_fault") is True else "Dynamic trace reference"
        out.append(f"- **{qualifier}:** `{trace}`")
    chain = reach.get("dynamic_chain") or []
    if chain and not path:
        out.append("- **Executed call chain (shadow stack at fault):**")
        out.append("  ```\n  " + "\n  -> ".join(chain) + "\n  ```")
    caveat = (reach.get("evidence") or {}).get("reachability_caveat")
    if caveat:
        out.append(f"- **⚠ Reachability caveat:** {caveat}")
    if reach.get("entry_component"):
        out.append(f"- **Entry component in classifier data:** `{reach['entry_component']}`; route and authentication evidence are not included.")
    kb = reach.get("keyword_bridge") or []
    if kb:
        out.append("- **Frontend/backend keyword bridge:** " + ", ".join(f"`{k}`" for k in kb))
    if not out:
        return "_No reachability evidence recorded._"
    return "\n".join(out)


def render_markdown(finding: dict, cls: dict, cvss: dict, cvss_v4: dict | None = None,
                    *, readiness: dict | None = None,
                    poc_filename: str | None = None,
                    trace_filename: str | None = None) -> str:
    t = finding.get("target", {}) or {}
    c = finding.get("crash", {}) or {}
    rc = finding.get("root_cause", {}) or {}
    inp = finding.get("input", {}) or {}
    repro = finding.get("repro", {}) or {}
    impact = finding.get("impact", {}) or {}
    disclosure = finding.get("disclosure", {}) or {}
    source = finding.get("source", {}) or {}
    fid = finding.get("finding_id", "F-UNKNOWN")
    readiness = readiness or {"ready_for_human_review": False, "blockers": ["Readiness checks were not run."]}

    review = " ⚠️ **analyst review required** (worst-case impact assumed)" if cls.get("needs_analyst_review") else ""
    tool_versions = repro.get("tool_versions", {}) or {}
    tv = ", ".join(f"{k} {v}" for k, v in tool_versions.items()) or "(record tool versions)"
    record_status = disclosure.get("status") or "Unsent draft"
    reported_on_value = disclosure.get("reported_on")
    previously_reported = bool(reported_on_value) or str(record_status).lower() in {
        "reported", "acknowledged", "under_review", "resolved", "published"
    }
    if previously_reported:
        ready_label = f"generated draft; source record status: {record_status}"
        draft_state = "Generated report update (not sent by this tool)"
    elif readiness.get("ready_for_human_review"):
        ready_label = "evidence checks complete; still an unsent draft"
        draft_state = "Unsent coordinated-disclosure draft"
    else:
        ready_label = "incomplete draft — resolve the items below before sending"
        draft_state = "Unsent coordinated-disclosure draft"
    blockers = readiness.get("blockers", [])
    blocker_text = "\n".join(f"- {item}" for item in blockers)
    if not blocker_text:
        blocker_text = "- Evidence checks passed. Review the complete package before sending."

    v4_rows = ""
    if cvss_v4:
        v4_rows = (f"\n| Severity (CVSS 4.0) | **{cvss_v4['base_score']} ({cvss_v4['severity']})** |"
                   f"\n| CVSS 4.0 vector | `{cvss_v4['vector']}` |")

    poc_sha = readiness.get("poc_sha256")
    if poc_filename and poc_sha:
        poc_attachment = f"- **Raw PoC attachment:** `{poc_filename}` (SHA-256 `{poc_sha}`, {readiness.get('poc_size')} bytes)"
    else:
        poc_attachment = "- **Raw PoC attachment:** unavailable; provide valid `input.bytes_hex`."

    impact_summary = impact.get("summary") or "Not recorded. An analyst must describe demonstrated impact; do not infer it from CWE or CVSS alone."
    cve_id = disclosure.get("cve_id") or "Not assigned in source record"
    contact = disclosure.get("vendor_contact") or "Not recorded"
    reported_on = reported_on_value or ("Not recorded" if previously_reported else "Not sent")
    response_window = disclosure.get("proposed_response_window_days")
    response_text = (f"Proposed window: {response_window} days after the initial report (not an agreed deadline)."
                     if response_window else "No response window recorded; agree one with the vendor or coordinator.")
    publication_date = disclosure.get("target_publication_date") or "Not set; coordinate with the vendor or coordinator."
    authorization = disclosure.get("authorization_scope") or "Not recorded; confirm authorization and scope before testing or sending."
    original_sha256 = inp.get("sha256") or "Not supplied"
    minimized_sha256 = inp.get("minimized_sha256") or "Not supplied"
    source_record = source.get("record") or {}
    source_block = ""
    if source_record:
        source_block = (
            "\n### Source dataset record\n\n"
            f"- **Run:** `{source_record.get('run_id', '?')}`\n"
            f"- **Classifier rule:** `{source_record.get('rule_id', '?')}` ({source_record.get('confidence', '?')} confidence)\n"
            f"- **Classifier SHA-1:** `{source_record.get('sha1', '?')}`\n"
            f"- **Rows with this rule in the classified CSV:** {source.get('rule_row_count', '?')}\n"
            f"- **Raw input:** {source_record.get('raw_input_status', 'Not recorded.')}\n"
            f"- **Classifier rationale:** {source_record.get('rationale', 'Not recorded.')}\n"
        )

    md = f"""# Vulnerability Disclosure Report — {fid}

> **{draft_state}:** {ready_label}. Handle the PoC and trace as sensitive research artifacts.

## 1. Summary

| | |
|---|---|
| Finding ID | `{fid}` |
| Vendor / Product | {t.get('vendor', '?')} / {t.get('product', t.get('binary', '?'))} |
| Affected version | {t.get('version', '?')} |
| Component (binary) | `{t.get('binary', '?')}` |
| Architecture | {t.get('arch', '?')} |
| Weakness | **{cls['cwe']}** — {cls['name']} |
| Severity | **{cvss['base_score']} ({cvss['severity']})**, CVSS {cvss['cvss_version']}{review} |
| CVSS vector | `{cvss['vector']}` |{v4_rows}

### Preparation checks

{blocker_text}

## 2. Classification & severity

{cls['rationale']}

CVSS base metrics: {", ".join(f"{k}:{v}" for k, v in cvss['metrics'].items())}. Verify Attack Vector (`AV`) and Privileges Required (`PR`) against the reachability evidence; review impact metrics before disclosure.

## 3. Technical description

- **Crash signal:** {c.get('signal', '?')}{f" ({c.get('access')} access)" if c.get('access') else ""}
- **Faulting PC:** `{c.get('fault_pc', '?')}`  |  **Fault address:** `{c.get('fault_addr', '?')}`
- **Sink:** `{rc.get('sink_api', rc.get('sink_func', '?'))}`{f" at `{rc.get('sink_addr')}`" if rc.get('sink_addr') else ""}{f" in `{rc.get('module')}`" if rc.get('module') else ""}
- **Root-cause dedup id:** `{rc.get('dedup_id', '?')}`
- **Root-cause notes:** {rc.get('description', 'Not recorded.')}
{source_block}

## 4. Impact

{impact_summary}

## 5. Attacker reachability

{_reach_block(finding, trace_filename)}

## 6. Proof of concept (minimal input)

- **Input SHA-256:** `{original_sha256}`
- **Minimized SHA-256:** `{minimized_sha256}`
- **Source CSV SHA-1:** `{inp.get('source_sha1', 'Not supplied')}`
- **Declared size:** {inp.get('size', '?')} bytes
{poc_attachment}

```text
{_hexdump(inp.get('bytes_hex', ''))}
```

## 7. Reproduction

- **Command:** `{repro.get('command') or 'Not provided in source record'}`
- **Target SHA-256:** `{t.get('sha256', '?')}`
- **Tool versions:** {tv}

Reproduce only in an authorized, isolated firmware test environment.

## 8. CVE request data (draft; not submitted)

- **CVE identifier:** {cve_id}
- **Vendor / product / affected version:** {t.get('vendor', '?')} / {t.get('product', t.get('binary', '?'))} / {t.get('version', '?')}
- **Affected component:** `{t.get('binary', '?')}` (target SHA-256 `{t.get('sha256', '?')}`)
- **Weakness:** {cls['cwe']} — {cls['name']}
- **Severity:** CVSS {cvss['cvss_version']} {cvss['base_score']} ({cvss['severity']}), `{cvss['vector']}`
- **Demonstrated impact:** {impact_summary}

## 9. Suggested remediation

{_suggested_fix(finding, cls)}

## 10. Coordinated disclosure

- **Status:** {record_status}
- **Vendor / coordinator contact:** {contact}
- **Reported on:** {reported_on}
- **Timeline:** {response_text}
- **Target publication date:** {publication_date}
- **Authorization / scope:** {authorization}

This report is prepared for coordinated disclosure. The included reproducer is intended for an authorized local test environment; do not use it against third-party devices. No vendor contact or disclosure date is implied unless recorded above.
"""
    return textwrap.dedent(md).strip() + "\n"


# Re-exported from csaf to keep a single source of truth for the fix wording.
from .csaf import _suggested_fix  # noqa: E402

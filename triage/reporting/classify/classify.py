#!/usr/bin/env python3
"""
Deterministic, offline CWE classifier + CVSS v3.1 scorer for fuzzing crash verdicts.

Reads the triage verdict rows (verdicts_*.csv) and, for each row, applies an
ORDERED rule table of crash observations -> CWE. The label is deterministic and
rule-based: no LLM decides the CWE. Every emitted CWE carries the
exact column values that caused it (evidence) and the rule's provenance. When no
rule matches with enough evidence, the tool ABSTAINS (empty CWE) -- a wrong label
costs more than a missing one.

CVSS: a vector is built from the entry point (httpd vs ucloud_v2) and the finding,
scored with the vendored FIRST v3.1 formula (cvss31.py). We only emit a score for
HIGH-confidence findings with a known entry point; everything else gets null, so we
never over-claim severity on a guess.

Usage:
  python3 classify.py verdicts.csv              # -> JSON lines (one finding per row)
  python3 classify.py verdicts.csv --csv out.csv --findings findings.md
  python3 classify.py --rules                   # print the rule table as markdown

Output JSON per row follows the shared finding-JSON schema (brief section 7):
  classification: {cwe, rationale}, severity: {cvss_version, vector, base_score}
plus deterministic extras: confidence, evidence[], rule_id, provenance.
"""
from __future__ import annotations
import csv, json, sys, argparse, os
import cvss31

# ---------------------------------------------------------------------------
# Small helpers over the row columns
# ---------------------------------------------------------------------------
def g(row, key):
    """Column value, normalised: missing/empty -> '' (classifier must tolerate
    the optional columns being absent in today's real data)."""
    return (row.get(key) or "").strip()

def modbase(m):
    """'libc.so.0+0x3e4c8' -> 'libc.so.0'; '?' -> '?'; '' -> ''."""
    return m.split("+", 1)[0] if m else m

def entry_point(row):
    """Entry point family from run_id. hh_* = httpd web handler; s7_/s8_/base_ =
    ucloud_v2 JSON parser. 'synthetic'/unknown -> None (no CVSS asserted)."""
    rid = g(row, "run_id")
    if rid.startswith("hh"):
        return "httpd"
    if rid.startswith(("s7", "s8", "base")):
        return "ucloud_v2"
    return None

def hexint(s):
    try:
        return int(s, 16)
    except (ValueError, TypeError):
        return None

def fault_addr_near_zero(row):
    """fault_addr within one page of 0 -> a NULL / NULL-struct dereference."""
    a = hexint(g(row, "fault_addr"))
    return a is not None and abs(a) < 0x1000

def pc_is_input_bytes(row):
    """pc, read as 4 bytes, is all printable ASCII -> saved pc overwritten by
    request data. Supporting evidence for a stack overflow (not required)."""
    v = hexint(g(row, "pc"))
    if v is None or v > 0xFFFFFFFF:
        return False
    b = v.to_bytes(4, "little")
    return all(32 <= x < 127 for x in b)

def has_format_specifiers(s):
    """%n (write-what-where) or a cluster of printf conversions in the input."""
    if "%n" in s:
        return True
    specs = sum(s.count("%" + c) for c in "sxXpd")
    return specs >= 3

# ---------------------------------------------------------------------------
# The rule table. ORDER MATTERS: first match wins (see conflict resolution note
# in README / analysis). Each rule declares the facts it needs (evidence),
# the CWE, accepted CWEs, confidence, a one-line reason, provenance, and an
# impact profile used by the CVSS builder.
#
# provenance: where the mapping comes from -- a CWE definition, a paper, or a
# public CVE of that class.
# impact: 'memwrite' (OOB write / stack smash -> code exec potential),
#         'injection' (command injection), 'dos' (crash only), None (no score).
# ---------------------------------------------------------------------------
def _pc_note(row):
    return "pc=input bytes; " if pc_is_input_bytes(row) else ""

RULES = [
    dict(id="R01", cwe="CWE-78", any_of=["CWE-78"], conf="high", impact="injection",
         evidence=["oracle"],
         needs=lambda r: g(r, "oracle") == "cmdi",
         reason="command-injection oracle fired: an input value with a shell metachar reached an executed command",
         provenance="CWE-78 def; CVE-2024-2812 (AC15 formWriteFacMac OS command injection)"),

    dict(id="R02", cwe="CWE-121", any_of=["CWE-121"], conf="high", impact="memwrite",
         evidence=["abort_msg"],
         needs=lambda r: "stack smashing" in g(r, "abort_msg").lower(),
         reason="libc stack-protector tripped (*** stack smashing detected ***): a stack buffer was overrun",
         provenance="CWE-121 def; glibc/uClibc SSP (-fstack-protector) canary check"),

    dict(id="R03", cwe="CWE-415", any_of=["CWE-415"], conf="medium", impact="dos",
         evidence=["abort_msg"],
         needs=lambda r: "double free" in g(r, "abort_msg").lower(),
         reason="allocator reported a double free / freed-chunk corruption",
         provenance="CWE-415 def; glibc/uClibc malloc consistency check"),

    dict(id="R04", cwe="CWE-476", any_of=["CWE-476"], conf="medium", impact="dos",
         evidence=["fault_addr", "sig"],
         needs=lambda r: fault_addr_near_zero(r),
         reason="fault address at/near 0: a NULL (or NULL-struct) pointer was dereferenced",
         provenance="CWE-476 def; standard GDB-exploitable 'near-null' heuristic"),

    dict(id="R05", cwe="CWE-787", any_of=["CWE-787"], conf="medium", impact="dos",
         evidence=["fault_access", "fault_region"],
         needs=lambda r: g(r, "fault_access") == "write" and g(r, "fault_region") == "read-only data",
         reason="write into read-only data: an out-of-bounds / wrong-target write (here a crash, DoS)",
         provenance="CWE-787 def; formSetSchedLed (strtok_r on a const default string)"),

    dict(id="R06", cwe="CWE-416", any_of=["CWE-416"], conf="medium", impact="dos",
         evidence=["fault_region"],
         needs=lambda r: g(r, "fault_region") == "freed block",
         reason="access to a freed heap block (guard heap) = use-after-free",
         provenance="CWE-416 def; AddressSanitizer / guard-heap use-after-free detection"),

    dict(id="R07", cwe="CWE-674", any_of=["CWE-674"], conf="low", impact="dos",
         evidence=["fault_region"],
         needs=lambda r: g(r, "fault_region") == "stack guard page",
         reason="fault on the stack guard page = unbounded recursion exhausted the stack (DoS)",
         provenance="CWE-674 def; CWE-787 would be wrong (no controlled write)"),

    dict(id="R08", cwe="CWE-787", any_of=["CWE-787", "CWE-122"], conf="high", impact="memwrite",
         evidence=["guard_mod", "fault_access"],
         needs=lambda r: g(r, "fault_region") == "heap past end" and g(r, "fault_access") == "write",
         reason="guard heap faults on a write just past a block end = heap out-of-bounds write",
         provenance="CWE-787/CWE-122 def; CVE-2016-4303 (cJSON parse_string heap overflow)"),

    dict(id="R09", cwe="CWE-125", any_of=["CWE-125", "CWE-126"], conf="medium", impact="dos",
         evidence=["fault_access", "fault_region"],
         needs=lambda r: g(r, "fault_region") == "heap past end" and g(r, "fault_access") == "read",
         reason="guard heap faults on a read just past a block end = heap over-read",
         provenance="CWE-125/CWE-126 def; CVE-2016-10749 (cJSON parse_string over-read)"),

    dict(id="R10", cwe="CWE-134", any_of=["CWE-134"], conf="medium", impact="dos",
         evidence=["first60", "mod"],
         needs=lambda r: has_format_specifiers(g(r, "first60")) and
                         (modbase(g(r, "mod")) == "libc.so.0" or
                          any(x in g(r, "abort_msg").lower() for x in ("printf", "snprintf", "vsnprintf"))),
         reason="input carries format specifiers and the crash is in the printf family = format-string bug",
         provenance="CWE-134 def; classic uncontrolled-format-string crash signature"),

    dict(id="R11", cwe="CWE-369", any_of=["CWE-369"], conf="medium", impact="dos",
         evidence=["sig"],
         needs=lambda r: g(r, "sig") == "8",
         reason="SIGFPE (signal 8) = divide-by-zero / integer division fault",
         provenance="CWE-369 def; SIGFPE is the canonical divide-by-zero signal"),

    dict(id="R12", cwe="CWE-835", any_of=["CWE-835", "CWE-400"], conf="low", impact="dos",
         evidence=["kind", "label"],
         needs=lambda r: g(r, "kind") == "hang" or g(r, "label").startswith("HANG"),
         reason="stable hang / CPU spin = infinite loop (uncontrolled resource consumption)",
         provenance="CWE-835/CWE-400 def; fuzzer hang = loop-with-unreachable-exit signature"),

    dict(id="R13", cwe="CWE-787", any_of=["CWE-787"], conf="high", impact="memwrite",
         evidence=["guard_mod", "label", "c_guard"],
         needs=lambda r: g(r, "label") == "GUARD-ONLY" and "libcloud" in g(r, "guard_mod"),
         reason="silent on the normal heap, faults on the guard heap inside libcloud = controlled heap OOB write (F1)",
         provenance="CWE-787 def; CVE-2016-4303 (cJSON parse_string, \\u skip -> heap overflow)"),

    dict(id="R14", cwe="CWE-119", any_of=["CWE-787", "CWE-122", "CWE-119"], conf="low", impact=None,
         evidence=["guard_mod", "label"],
         needs=lambda r: g(r, "label") == "GUARD-ONLY" and g(r, "guard_mod") and "libcloud" not in g(r, "guard_mod"),
         reason="guard fault lands inside libc after the heap was already corrupted = buffer error, exact class unpinned",
         provenance="CWE-119 (parent class) def; low confidence by policy -- crash site is not the bug site"),

    dict(id="R15", cwe="CWE-121", any_of=["CWE-121"], conf="high", impact="memwrite",
         evidence=["pc", "mod", "lrmod"],
         needs=lambda r: g(r, "label") == "STANDALONE" and g(r, "mod") == "?",
         reason="crashes alone with pc outside every module and return address in the handler = stack overflow, control of pc (F2)",
         provenance="CWE-121 def; CVE-2022-44169 (formSetVirtualSer stack overflow)"),

    dict(id="R16", cwe="CWE-119", any_of=["CWE-121", "CWE-787", "CWE-119"], conf="low", impact=None,
         evidence=["mod", "lrmod"],
         needs=lambda r: g(r, "label") == "STANDALONE" and modbase(g(r, "mod")) == "libc.so.0",
         reason="crashes alone but the fault is inside libc after corruption = buffer error, exact class unpinned",
         provenance="CWE-119 (parent class) def; low confidence by policy -- crash site is not the bug site"),
]

# Labels that are explicitly 'not a target bug' -> abstain with a clear reason.
ABSTAIN_REASON = {
    "NOT-REPRODUCED": "did not reproduce on replay: no fault evidence",
    "NEEDS-HISTORY": "crash needs earlier inputs: no standalone fault to classify",
    "HARNESS-ERROR": "harness error, not a target-code fault",
    "STANDALONE-VARIES": "crashes in a different place each replay: non-deterministic, no stable class",
}

# ---------------------------------------------------------------------------
# CVSS: build a vector from entry point + finding, then score it.
# ---------------------------------------------------------------------------
def cvss_metrics(entry, impact):
    """Return the 8 base metrics as a dict, with the per-metric rationale.

    Entry point fixes exposure (AV/AC/PR); the impact profile fixes C/I/A.
    AV:N and PR:N/L should be *confirmed* by the reachability certificate (#3);
    here they are derived from the entry-point family and flagged in the report.
    """
    if entry == "httpd":
        base = {"AV": "N", "AC": "L", "PR": "L", "UI": "N", "S": "U"}
        why = {"AV": "N: reached over the network via /goform HTTP handler",
               "AC": "L: a single crafted request triggers it",
               "PR": "L: handler is post-auth in our harness (login bypassed); confirm pre/post-auth via #3",
               "UI": "N: no victim interaction", "S": "U: impact stays in the httpd process"}
    elif entry == "ucloud_v2":
        base = {"AV": "N", "AC": "H", "PR": "N", "UI": "N", "S": "U"}
        why = {"AV": "N: ucloud_v2 is the network-facing cloud JSON service",
               "AC": "H: the overflow needs a narrow malformed \\u escape edge case",
               "PR": "N: pre-auth JSON parser (derive/confirm with #3 reachability)",
               "UI": "N: no victim interaction", "S": "U: impact stays in the parser process"}
    else:
        return None, None
    if impact in ("memwrite", "injection"):
        base.update({"C": "H", "I": "H", "A": "H"})
        why.update({"C": "H / I: H: controlled write or injected command can read/alter memory & state",
                    "A": "H: the process is crashed/controlled"})
    elif impact == "dos":
        base.update({"C": "N", "I": "N", "A": "H"})
        why.update({"C": "N / I: N: crash only, no data read or write primitive",
                    "A": "H: the service is taken down"})
    else:
        return None, None
    return base, why

def cvss_for(entry, impact, confidence):
    """Emit CVSS only for HIGH-confidence findings with a known entry point."""
    if confidence != "high" or entry is None or impact is None:
        return None
    metrics, _ = cvss_metrics(entry, impact)
    if metrics is None:
        return None
    vector = cvss31.build_vector(metrics)
    score = cvss31.score_vector(vector)
    return {"cvss_version": "3.1", "vector": vector,
            "base_score": score, "severity": cvss31.severity(score)}

# ---------------------------------------------------------------------------
# Classify one row
# ---------------------------------------------------------------------------
def classify_row(row):
    entry = entry_point(row)
    for rule in RULES:
        if rule["needs"](row):
            ev = {col: g(row, col) for col in rule["evidence"]}
            rationale = _pc_note(row) if rule["id"] == "R15" else ""
            rationale += rule["reason"]
            sev = cvss_for(entry, rule["impact"], rule["conf"])
            return {
                "classification": {"cwe": rule["cwe"], "rationale": rationale},
                "severity": sev or {"cvss_version": None, "vector": None, "base_score": None, "severity": None},
                "confidence": rule["conf"],
                "cwe_any_of": rule["any_of"],
                "evidence": ev,
                "rule_id": rule["id"],
                "provenance": rule["provenance"],
                "entry_point": entry,
            }
    # No rule matched -> abstain.
    reason = ABSTAIN_REASON.get(g(row, "label"))
    if reason is None:
        lab = g(row, "label")
        if g(row, "sig") == "9":
            reason = "SIGKILL (timeout / out of memory): not a memory-safety fault class"
        elif lab.startswith("FLAKY"):
            reason = "flaky, mostly non-reproducing: no stable fault to classify"
        else:
            reason = "no rule matched with sufficient evidence"
    return {
        "classification": {"cwe": "", "rationale": "abstain: " + reason},
        "severity": {"cvss_version": None, "vector": None, "base_score": None, "severity": None},
        "confidence": "none",
        "cwe_any_of": [],
        "evidence": {},
        "rule_id": "ABSTAIN",
        "provenance": "abstain policy: a wrong label costs more than a missing one",
        "entry_point": entry,
    }

def classify_file(path):
    with open(path, newline="") as f:
        for row in csv.DictReader(f):
            res = classify_row(row)
            res["run_id"] = g(row, "run_id")
            res["sha1"] = g(row, "sha1")
            res["case_id"] = g(row, "case_id")
            res["label"] = g(row, "label")
            yield res

# ---------------------------------------------------------------------------
# Rendering
# ---------------------------------------------------------------------------
def rules_markdown():
    hdr = "| Rule | Facts it needs | CWE | Conf. | One-line reason | Source |\n|---|---|---|---|---|---|\n"
    rows = []
    for r in RULES:
        facts = ", ".join(r["evidence"])
        rows.append(f"| {r['id']} | {facts} | {r['cwe']} | {r['conf']} | {r['reason']} | {r['provenance']} |")
    rows.append("| ABSTAIN | no rule matched / non-fault label | (none) | — | output no CWE | a wrong label costs more than a missing one |")
    return hdr + "\n".join(rows) + "\n"

def to_csv(results, path):
    cols = ["run_id", "sha1", "case_id", "label", "cwe", "confidence", "rule_id",
            "cvss_vector", "cvss_score", "cvss_severity", "entry_point", "evidence", "rationale"]
    with open(path, "w", newline="") as f:
        w = csv.writer(f)
        w.writerow(cols)
        for r in results:
            sev = r["severity"]
            w.writerow([r["run_id"], r["sha1"], r["case_id"], r["label"],
                        r["classification"]["cwe"], r["confidence"], r["rule_id"],
                        sev["vector"] or "", sev["base_score"] if sev["base_score"] is not None else "",
                        sev["severity"] or "", r["entry_point"] or "",
                        "; ".join(f"{k}={v}" for k, v in r["evidence"].items()),
                        r["classification"]["rationale"]])

def main():
    ap = argparse.ArgumentParser(description="Deterministic CWE + CVSS classifier for fuzzing verdicts.")
    ap.add_argument("csv", nargs="?", help="verdicts CSV to classify")
    ap.add_argument("--csv", dest="out_csv", help="write classified.csv here")
    ap.add_argument("--json", dest="out_json", help="write JSON-lines (finding schema) here")
    ap.add_argument("--rules", action="store_true", help="print the rule table as markdown and exit")
    args = ap.parse_args()

    if args.rules:
        sys.stdout.write(rules_markdown())
        return
    if not args.csv:
        ap.error("need a verdicts CSV (or --rules)")

    results = list(classify_file(args.csv))
    if args.out_csv:
        to_csv(results, args.out_csv)
    if args.out_json:
        with open(args.out_json, "w") as f:
            for r in results:
                f.write(json.dumps(r) + "\n")
    if not (args.out_csv or args.out_json):
        for r in results:
            print(json.dumps(r))

if __name__ == "__main__":
    main()

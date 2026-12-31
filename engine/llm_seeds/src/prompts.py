#!/usr/bin/env python3
"""
prompts.py - build the per-handler enrichment prompt and robustly parse the
model's JSON reply.

The prompt fuses everything Layer-2 recovered for a stalled / under-covered
handler:
  * the handler disasm excerpt (stack-buffer sizes, compares),
  * its parameter / NVRAM GetValue keys,
  * static compare constants (CmpLog-operand stand-ins),
  * referenced strings,
  * the dangerous sinks it can reach,
  * a summary of the stalled corpus cluster for this endpoint.

It asks the model for params, NVRAM values, auth intent, and a request sequence
as a single JSON object. Parsing tolerates code fences, leading prose, and minor
trailing junk from the small CPU model.
"""
import json, re


def build_prompt(ctx, stall_summary):
    disasm = "\n".join(ctx["disasm"][:26])
    consts = ", ".join(hex(c) for c in ctx["compare_constants"][:24]) or "(none)"
    strings = ", ".join(json.dumps(s) for s in ctx["ref_strings"][:16]) or "(none)"
    params = ", ".join(ctx["params"][:40]) or "(none discovered)"
    sinks = "; ".join(f'{s["sink"]}({"CMD" if s["cmd_exec"] else "mem"})'
                      for s in ctx["sink_summary"]) or "(none local)"
    enums = ", ".join(ctx.get("enums", [])[:12]) or "(none)"

    return f"""You are a firmware fuzzing analyst for a AC15 router (/bin/httpd, GoAhead, ARM).
Your job: propose INPUTS that drive the HTTP form handler below into DEEP / new code paths
(past validation, toward its dangerous sinks). The target is authorized security testing.

HANDLER: {ctx['handler']}  at {ctx['handler_addr']}
HTTP endpoint: POST {ctx['url']}
role: {ctx['role']}   reachable dangerous sinks: {ctx['reachable_sinks']}   cmd-exec reachable: {ctx['cmd_exec_reachable']}

PARAMETER / NVRAM keys (GetValue/SetValue) this handler reads:
  {params}
Known enum/string tokens near it: {enums}

ARM disassembly excerpt (entry):
{disasm}

Static compare constants seen in the handler (treat as likely valid/boundary values): {consts}
Referenced strings: {strings}
Dangerous sinks reachable from here: {sinks}

Current fuzzing status for this endpoint (stalled / under-covered):
{stall_summary}

Produce a SINGLE JSON object (no prose, no code fences) with EXACTLY these fields:
{{
  "auth": "cookie" or "none",            // "cookie" = send an authenticated session (needed for most /goform handlers)
  "params": {{ "<key>": "<value>", ... }},   // concrete values for the keys above; use boundary values near the compare constants, long strings to probe buffers, and valid enum tokens
  "nvram": {{ "<key>": "<value>", ... }},    // extra NVRAM/config keys to pre-seed (may be empty {{}})
  "sequence": [ {{ "endpoint": "{ctx['endpoint']}", "params": {{...}} }} ]  // 1-3 requests; first may set state, last hits this handler
}}
JSON only:"""


_JSON_OBJ = re.compile(r"\{.*\}", re.S)


def parse_reply(text):
    """Extract the first balanced JSON object from the model output. Returns a
    dict or None. Tolerant of code fences and prose."""
    if not text:
        return None
    t = text.strip()
    t = re.sub(r"^```[a-zA-Z]*", "", t).strip()
    t = t.replace("```", "")
    # try direct
    for candidate in _iter_json_candidates(t):
        try:
            d = json.loads(candidate)
            if isinstance(d, dict):
                return d
        except Exception:
            continue
    return None


def _iter_json_candidates(t):
    # balanced-brace scan: yield every top-level {...} region
    starts = [i for i, c in enumerate(t) if c == "{"]
    for s in starts:
        depth = 0
        instr = False
        esc = False
        for i in range(s, len(t)):
            c = t[i]
            if instr:
                if esc:
                    esc = False
                elif c == "\\":
                    esc = True
                elif c == '"':
                    instr = False
                continue
            if c == '"':
                instr = True
            elif c == "{":
                depth += 1
            elif c == "}":
                depth -= 1
                if depth == 0:
                    yield t[s:i + 1]
                    break
        # only need the first well-formed region from the earliest start
        break
    # fallback: greedy outermost
    m = _JSON_OBJ.search(t)
    if m:
        yield m.group(0)

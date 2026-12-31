"""Which pipeline stages run on which CPU architecture family, and why the others do not.

run.sh asks this table (through detect_arch.py, which writes ARCH_UNSUPPORTED / ARCH_REASON_<stage> into
0_unpack/arch.env) before every stage. A stage that is not supported for the image's architecture is NOT run and
is reported as `unsupported` with the reason below, in the run log, metrics/stage_status.csv and REPORT.md. It is
never reported as passed.

The reasons are facts of this code base (what each stage is built for), checked when the table was written:
  - the web-server harness, gradient shim and crash-context preloads are ARM EABI5 uClibc builds
    (harness/web_harness/*.so, engine/gradient_feedback/libdispatch_grad.uclibc.so, triage/root_cause/build.sh uses
    arm-linux-gnueabi-gcc), started with qemu-arm-static;
  - the static analysis disassembles with capstone CS_ARCH_ARM (engine/static_analysis/extract_cgi.py);
  - the web campaign, its coverage replay and triage use the ARM AFL++ QEMU runner /afl;
  - patchdiff replays web findings with qemu-arm-static (triage/patch_diff/patchdiff.py).
"""
from __future__ import annotations

# Stage order of run.sh (ORDER), for reference and tests.
PIPELINE_STAGES = ("unpack", "arch", "detect", "bootcheck", "static", "interfaces", "mutator", "sequences", "llm",
                   "gradient", "nonnet", "baseline", "dispatch", "multinode", "coverage", "nonnet_wait", "netsvc",
                   "netsvc_wait", "triage", "rootcause", "summary", "result", "patchdiff")

# Stages of the network (web server) scope: DISPATCH layers 1-4 and everything that consumes its campaign.
NETWORK_STAGES = ("detect", "bootcheck", "static", "interfaces", "mutator", "sequences", "llm", "gradient",
                  "baseline", "dispatch", "multinode", "coverage", "triage", "rootcause", "patchdiff")

_ARM_SHIMS = ("the web-server harness and its preloads (harness/web_harness/libharness.so, persistent_hook.so, segloc.so) "
              "and the gradient shim (engine/gradient_feedback/libdispatch_grad.uclibc.so) are ARM EABI5 uClibc builds run "
              "under qemu-arm; no {fam} build of them exists")
_REASONS = {
    "detect": "web-server detection runs (report only), but the web engine that would use its result is ARM32-only; "
              "see the other network stages",
    "bootcheck": _ARM_SHIMS,
    "static": "static analysis disassembles with capstone ARM mode (engine/static_analysis/extract_cgi.py: "
              "CS_ARCH_ARM) and reads ARM handler tables; no {fam} decoder",
    "interfaces": "interface recovery reads the static stage's ARM disassembly (engine/interface_recovery); "
                  "no {fam} support",
    "mutator": "the DISPATCH request mutator is built from the static stage's grammar, which is ARM-only",
    "sequences": "request-sequence inference replays the web server under the ARM harness (engine/stateful)",
    "llm": "LLM seed enrichment validates candidates through the ARM harness (engine/llm_seeds)",
    "gradient": "the gradient shim engine/gradient_feedback/libdispatch_grad.uclibc.so is an ARM uClibc build",
    "baseline": "the web baseline uses the ARM AFL++ QEMU runner /afl and the ARM harness preloads",
    "dispatch": "DISPATCH layers 1-4 need the ARM harness, gradient shim and ARM /afl runner: " + _ARM_SHIMS,
    "multinode": "the multi-node engine runs the same ARM guest shims (engine/distributed/build.sh)",
    "coverage": "real coverage replays the web campaign with the ARM /afl runner and ARM preloads "
                "(engine/coverage/real_coverage.sh)",
    "triage": "web crash triage replays under qemu-arm-static with the ARM segloc.so preload",
    "rootcause": "root-cause triage builds its guest modules with arm-linux-gnueabi-gcc (triage/root_cause/build.sh)",
    "patchdiff": "patch-diff replays web findings with qemu-arm-static (triage/patch_diff/patchdiff.py)",
}

FAMILIES = {
    # family: (qemu user-mode binary, default AFL++ QEMU runner dir, env var that overrides the runner dir)
    "arm32le": ("qemu-arm-static", "/afl", None),
    "mips32le": ("qemu-mipsel-static", "/afl-mipsel", "SAPTANG_AFL_PATH_MIPS32LE"),
    "mips32be": ("qemu-mips-static", "/afl-mips", "SAPTANG_AFL_PATH_MIPS32BE"),
}
NETWORK_FAMILIES = ("arm32le",)


# Stages whose job is done, for the network daemons of MIPS images, by the netsvc stage (engine/netsvc, 8_netsvc/):
# their reason says so. The ARM stages themselves still do not run there and stay UNSUPPORTED.
NETSVC_FAMILIES = ("mips32le", "mips32be")
_NETSVC_NOTE = ("; on {fam} the network daemons (uhttpd with /ubus, dnsmasq, odhcp6c) are fuzzed by the netsvc stage "
                "instead (engine/netsvc/run_netsvc.sh, 8_netsvc/<target>/stage_status.tsv says what replaces this stage)")
_NETSVC_STAGES = ("detect", "bootcheck", "static", "interfaces", "mutator", "dispatch", "coverage", "triage")


def unsupported(family: str) -> dict[str, str]:
    """{stage: reason} for every stage that does not run on `family`. Empty for arm32le (the original pipeline)."""
    if family in NETWORK_FAMILIES:
        return {}
    if family in FAMILIES:
        return {s: _REASONS[s].format(fam=family) + (_NETSVC_NOTE.format(fam=family)
                                                     if family in NETSVC_FAMILIES and s in _NETSVC_STAGES else "")
                for s in NETWORK_STAGES}
    reason = f"no execution profile for this CPU ({family}): only arm32le, mips32le and mips32be images run"
    return {s: reason for s in PIPELINE_STAGES if s not in ("unpack", "arch", "summary", "result")}

#!/usr/bin/env bash
# Shared configuration for the UNIFIRM fuzzing substrate (sourced by run_*.sh).
# Override any of these by exporting before calling the run scripts.
set -euo pipefail

HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ROOT="$(cd "$HERE/../.." && pwd)"

# --- target ---
export ROOTFS="${ROOTFS:-$ROOT/rootfs}"
export TARGET="${TARGET:-$ROOTFS/bin/httpd}"
export QEMU_LD_PREFIX="${QEMU_LD_PREFIX:-$ROOTFS}"      # uClibc loader + libs live here

# --- AFL++ qemu mode (must be BUILT; see build_qemuafl.sh) ---
export AFL_PATH="${AFL_PATH:-/usr/lib/aflplusplus}"
# Prefer a locally-built qemuafl tracer (build_qemuafl.sh drops it under .deps) when
# the AFL_PATH one is absent, so the campaign runs with no env vars set by hand.
# afl-fuzz -Q locates afl-qemu-trace via AFL_PATH, so pointing AFL_PATH (a real AFL
# var) at it is enough -- and avoids exporting AFL_QEMU_TRACE.
if [ ! -x "$AFL_PATH/afl-qemu-trace" ] && [ -x "$HERE/.deps/AFLplusplus/afl-qemu-trace" ]; then
  export AFL_PATH="$HERE/.deps/AFLplusplus"
fi
# NOT exported: AFL_QEMU_TRACE is not a real AFL variable (afl-fuzz finds
# afl-qemu-trace via AFL_PATH / its own dir). Keeping it unexported silences
# afl's "Mistyped AFL environment variable" warning while the run scripts still
# use $AFL_QEMU_TRACE for the preflight exec-check and the showmap hint line.
AFL_QEMU_TRACE="${AFL_QEMU_TRACE:-$AFL_PATH/afl-qemu-trace}"

# --- layer artifacts ---
export GRAMMAR="${GRAMMAR:-$ROOT/engine/static_analysis/out/grammar.json}"
export SINKS="${SINKS:-$ROOT/engine/static_analysis/out/sinks.json}"
export MUTATOR="${MUTATOR:-$ROOT/engine/mutator/dispatch_mutator.so}"
export GRAD_SO="${GRAD_SO:-$ROOT/engine/gradient_feedback/libdispatch_grad.uclibc.so}"   # ARM, in guest
export SEEDS="${SEEDS:-$ROOT/engine/mutator/seeds}"

# --- harness: the UNIFIRM desock shim (rehosts httpd from the image alone).
#     Default is our libharness.so (layer1); override to use another. ---
export HARNESS_PRELOAD="${HARNESS_PRELOAD:-$HERE/libharness.so}"
# uClibc keeps dlsym in libdl.so.0 which httpd does not link; both the harness and
# the grad hook need it, so we force-preload it FIRST (host path; qemu open()=host FS).
export GUEST_LIBDL="${GUEST_LIBDL:-$ROOTFS/lib/libdl.so.0}"

# --- Layer 1 persistent config (OPT-IN; DISABLED by default -- see run_dispatch.sh) ---
# STATUS (P4, implemented + tested rigorously 2026-12): persistent mode is IMPLEMENTED
# (harness loop support + EXITS wiring, below) but does NOT work on this target yet; the
# blocker is resource/state leakage, not plumbing. Evidence from live RE + 3 arm-and-run
# tests (qemuafl, ARM):
#   * httpd is NON-PIE ET_EXEC (entry 0xf9b0) -> absolute addrs, no PIE offset. It is
#     EVENT-DRIVEN (GoAhead): the real service loop was pinned to
#         main()            @0x2e450  (init: socket setup, network-wait sleep, config)
#         service-loop top  @0x2e910  (while(!finished){ socketProcess@0x1c31c;
#                                       if(>0) fd_dispatch@0x1c818; ... })
#     socketProcess contains select@0x1c624; the fd-dispatch accepts via @0x1bc70.
#     On ARM, AFL_QEMU_PERSISTENT_RET is x86-only, so the loop must end at a natural
#     return or (what we use) an exit -> AFL_QEMU_PERSISTENT_EXITS=1 with START=0x2e910.
#   * EMPIRICAL RESULTS (all FAIL):
#       0xbec84 (a getter helper)      -> "Unable to communicate with fork server" ABORT.
#       0x2e450 (main, incl. init)     -> re-runs socket setup each loop -> socket() flood.
#       0x2e910 (correct loop top)     -> first exec HANGS: httpd's per-request sockets
#                                         (status queries) + the harness socketpairs are
#                                         never freed across iterations (qemuafl does NOT
#                                         restore memory -- its snapshot mode is removed),
#                                         so fds accumulate -> flood -> fd exhaustion/hang.
#   * This is Concern-1 proven: with no memory/fd reset, GoAhead/handler state (sockets,
#     webs_t pool, wp->vars) leaks per iteration -> instability + non-reproducible crashes
#     (a C6 violation). Fixing it needs the harness to track+free every per-iteration fd
#     AND reset GoAhead internals each loop (large, fragile), or a qemuafl with working
#     snapshot/memory-restore (not available in this build).
# CONCLUSION: keep persistent OFF. Fork mode is correct, faithful, campaign-verified
# (100% stability, reproducible crashes) and is the engine's winning axis (C6); the
# throughput persistent would buy is the one axis that does not decide this benchmark,
# while its risk (non-reproducible crashes) hits the one that does. The scaffolding
# below (USE_PERSISTENT=1, EXITS+GPR, HARNESS_PERSISTENT loop) is left ready for a future
# effort that solves the per-iteration fd/state reset.
export PERSISTENT_ADDR="${PERSISTENT_ADDR:-0x2e910}"   # pinned service-loop top (see above)
export PERSISTENT_HOOK="${PERSISTENT_HOOK:-$HERE/persistent_hook.so}"   # built by build_qemuafl? no: see README
export PERSISTENT_CNT="${PERSISTENT_CNT:-10000}"       # re-fork every N iters (stability valve)

# --- shared knobs ---
export TIMEOUT_MS="${TIMEOUT_MS:-2000}"
export DURATION="${DURATION:-3600}"                    # seconds per run (default 1 CPU-hour)

# --- optional oracle / ablation knobs (default OFF; qemu-user passes the host env
#     into the guest, so run_baseline.sh and run_dispatch.sh inherit these alike) ---
# P2  over-long-copy oracle (CWE-121): crash when a GetValue value exceeds N bytes
#     (N<=0 / unset = OFF). Lives in the SHARED harness -> fair to BOTH engines, like
#     the always-on command-injection oracle. Set to 512-1024 to enable; keep it well
#     above legitimate router config-value lengths to hold the false-positive rate down.
export HARNESS_OVERFLOW_ORACLE="${HARNESS_OVERFLOW_ORACLE:-0}"
# P1  Layer-4 gradient ablation: 1 = keep the interposers (passthrough) but emit no
#     gradient edges, to isolate Layer 4's contribution in the §6.5 matrix. Empty = ON.
export UNIFIRM_GRAD_DISABLE="${UNIFIRM_GRAD_DISABLE:-}"
# P3  Layer-3b composite scheduler (host-side, read by the custom mutator): reallocate
#     per-seed energy by sink-directedness + Thompson bandit. 1/true = on, else off.
#     Enable per-run with  SCHED=1 ./run_dispatch.sh . UNIFIRM_SCHED_BASE = energy base.
export UNIFIRM_SCHED="${UNIFIRM_SCHED:-${SCHED:-0}}"
export UNIFIRM_SCHED_BASE="${UNIFIRM_SCHED_BASE:-256}"
# P6  mutator in-place mode: for the ~20% non-generate slice, mutate the incoming request
#     IN PLACE (keep endpoint + param keys + other values verbatim -> preserves CmpLog/
#     havoc tokens; mutate one value). 1/default = on, 0 = old blind byte-havoc. The ~80%
#     from-scratch generation (the proven reach) is unchanged either way.
export UNIFIRM_INPLACE="${UNIFIRM_INPLACE:-1}"
# P7  -x dictionary (grammar endpoints/params + GoAhead tokens); applied to BOTH engines.
export DICT="${DICT:-$ROOT/engine/static_analysis/out/dict.txt}"
# CmpLog+CompCov toggle (for the A/B that proves CmpLog earns its ~2x dual-exec cost).
export CMPLOG="${CMPLOG:-1}"
# P8  STATE-GATE (guest env, set in harness.c): value-dependent gating of the Layer-4
#     length-gradient edge at gated GetValue sinks (table in engine/gradient_feedback/state_gate/, built by
#     resolve_gates.py from the real binary -- 12 gated endpoints / 91 gated sinks). With
#     HARNESS_STATE_GATE=1 a gated sink's gradient edge fires ONLY when its runtime-resolved
#     guard predicate actually holds (alias-aware .extra./.ssid0., endpoint-scoped), so the
#     fuzzer is rewarded for growing a value only on a reachable path. Unset (default) =
#     byte-for-byte the pre-P8 harness; this knob is NOT exported here (it is a guest-side
#     HARNESS_* var, propagated like HARNESS_OVERFLOW_ORACLE via QEMU_SET_ENV if you want it
#     campaign-wide -- see run_dispatch.sh). See engine/gradient_feedback/state_gate/REPORT.md.
export HARNESS_STATE_GATE="${HARNESS_STATE_GATE:-}"

say(){ printf '\033[1;36m[dispatch]\033[0m %s\n' "$*"; }

preflight(){
  [ -x "$AFL_QEMU_TRACE" ] || { echo "MISSING afl-qemu-trace at $AFL_QEMU_TRACE -- run build_qemuafl.sh"; exit 2; }
  command -v afl-fuzz >/dev/null || { echo "afl-fuzz not found"; exit 2; }
  [ -f "$TARGET" ] || { echo "target not found: $TARGET"; exit 2; }
  [ -d "$SEEDS" ]  || { echo "seeds not found: $SEEDS (run layer3 enrich_seeds.py)"; exit 2; }
}

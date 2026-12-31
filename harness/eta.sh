#!/usr/bin/env bash
# ETA helper for run.sh -- estimates how long a staged run will take and prints a live
# "time remaining / projected finish" line at each stage boundary.
#
# History is PERSISTENT across runs, not per-run: a cross-run log at $T/eta_history.csv
# (T = the base output folder, stable across runs), keyed by firmware sha256 + cores, so
# repeat runs of the SAME firmware (the common case) get a real, improving estimate.
#
# Why it is reliable: the fuzz window (dispatch/baseline/multinode) is a hard time-capped
# formula, not a guess. Everything else is the median of that exact (firmware, cores,
# stage) from eta_history.csv, or a cold-start default on the first run. A stage that is
# flag-disabled this run (COV=0, STATEFUL=0, RCTRIAGE=0, ...) is estimated near-zero
# instead of its cap, because the flags that decide whether it even runs are read here too.
# This file only reads timings and prints lines -- it never touches inputs, the target,
# crashes or scoring.
#
# Disable entirely with  ETA=0 ./run.sh ...  (nothing below runs).
#
# Globals it reads (set by run.sh): STAGES, SECS, MET, T, FW_SHA, CORES, BASELINE_RUN, and
# the usual flags/caps (COV, COV_SECS, STATEFUL, STATEFUL_SECS, RCTRIAGE, NONNET_SECS,
# PATCHDIFF_SECS, PERSIST).

eta_fmt() {  # seconds -> "7m30s"
  local s=${1:-0}; [ "$s" -lt 0 ] && s=0
  printf '%dm%02ds' "$((s / 60))" "$((s % 60))"
}

eta_finish() {  # seconds-from-now -> wall clock "HH:MM"
  date -d "+${1:-0} seconds" +%H:%M 2>/dev/null || date +%H:%M
}

# Persistent cross-run history file (shared by every run against this $T, i.e. every run of
# every firmware in this Output/ base). One line per finished stage of every past run:
#   fw_sha,cores,stage,seconds
ETA_HIST_FILE="${ETA_HIST_FILE:-$T/eta_history.csv}"

eta_hist() {  # median seconds for stage $1 on THIS firmware+cores, from eta_history.csv
  local f="$ETA_HIST_FILE" vals n
  [ -f "$f" ] || return 1
  vals=$(awk -F, -v s="$1" -v fw="${FW_SHA:-}" -v c="${CORES:-1}" \
    'fw!="" && $1==fw && $2==c && $3==s && $4 ~ /^[0-9]+$/ {print $4}' "$f" 2>/dev/null | sort -n)
  [ -n "$vals" ] || return 1
  n=$(printf '%s\n' "$vals" | wc -l | tr -d ' ')
  printf '%s\n' "$vals" | awk -v k="$(( (n + 1) / 2 ))" 'NR==k{print; exit}'
}

eta_hist_append() {  # record stage $1's actual time $2, for future runs of this firmware
  case "$1" in                                  # switched off: its ~0 s says nothing about a real run
    rootcause)  if [ "${RCTRIAGE:-1}" = 0 ]; then return 0; fi ;;
    sequences)  if [ "${STATEFUL:-1}" = 0 ]; then return 0; fi ;;
    coverage)   if [ "${COV:-1}" != 1 ]; then return 0; fi ;;
    interfaces) if [ "${L2B:-1}" != 1 ]; then return 0; fi ;;
  esac
  [ -n "${FW_SHA:-}" ] || return 0
  mkdir -p "$(dirname "$ETA_HIST_FILE")" 2>/dev/null || return 0
  echo "$FW_SHA,${CORES:-1},$1,$2" >> "$ETA_HIST_FILE" 2>/dev/null || true
}

eta_default() {  # cold-start fallback (seconds) when no history exists for stage $1 yet
  case "$1" in
    unpack) echo 20 ;;  arch) echo 5 ;;  detect) echo 15 ;;  bootcheck) echo 30 ;;
    static) echo 60 ;;  interfaces) echo 40 ;;  mutator) echo 30 ;;
    sequences) echo 300 ;;   # rough; STATEFUL_SECS=600 is a cap, not a typical value -- see eta_est
    gradient) echo 5 ;;  triage) echo 60 ;;  rootcause) echo 180 ;;
    llm) echo 120 ;;  summary) echo 5 ;;  result) echo 120 ;;
    nonnet) echo 5 ;;  nonnet_wait) echo 30 ;;  netsvc) echo 5 ;;  netsvc_wait) echo 30 ;;
    patchdiff) echo "${PATCHDIFF_SECS:-120}" ;;
    *) echo 30 ;;
  esac
}

eta_est() {  # best estimate (seconds) for stage $1, flag-aware
  local s=$1 h nc
  case " ${ARCH_UNSUPPORTED:-} " in *" $s "*) echo 1; return ;; esac    # arch stage: this CPU cannot run it (set after the arch stage)
  case "$s" in
    baseline)
      echo "$((SECS + 60))"; return ;;
    dispatch)
      [ "${PERSIST:-0}" = 1 ] && { echo "$SECS"; return; }   # persist tag: run_persistent.sh sleeps exactly DURATION, no +60
      echo "$((SECS + 60))"; return ;;
    multinode) echo "$SECS"; return ;;
    coverage)
      [ "${COV:-1}" != 1 ] && { echo 1; return; }                  # COV=0: stage no-ops immediately
      local cap; nc=1; [ "${BASELINE_RUN:-0}" = 1 ] && nc=2
      cap=$(( ${COV_SECS:-900} * nc ))
      if h=$(eta_hist coverage) && [ "$h" -lt "$cap" ]; then cap=$h; fi
      echo "$cap"; return ;;
    sequences)
      [ "${STATEFUL:-1}" = 0 ] && { echo 1; return; }               # STATEFUL=0: stage no-ops immediately
      h=$(eta_hist sequences) && { echo "$h"; return; }             # prefer real history over the cap
      eta_default sequences; return ;;
    rootcause)
      [ "${RCTRIAGE:-1}" = 0 ] && { echo 1; return; }
      h=$(eta_hist rootcause) && { echo "$h"; return; }
      eta_default rootcause; return ;;
    nonnet) ;;                                  # only starts the campaigns (seconds): history or default below
    nonnet_wait)
      # tag "nonnet" (NET=0): nothing runs next to the campaigns, so this stage waits for all of them
      if [ "${NET:-1}" = 0 ]; then echo "$(( ${NONNET_SECS:-$SECS} + 60 ))"; return; fi
      # no web campaign runs next to them on this CPU (dispatch unsupported): they run for the whole budget
      case " ${ARCH_UNSUPPORTED:-} " in *" dispatch "*) echo "$(( ${NONNET_SECS:-$SECS} + 60 ))"; return ;; esac ;;
    netsvc|netsvc_wait)
      [ "${ARCH_FAMILY:-arm32le}" = arm32le ] && { echo 1; return; }   # ARM: run.sh skips these stages
      [ "$s" = netsvc_wait ] && { echo "$(( ${NETSVC_SECS:-$SECS} + 60 ))"; return; } ;;
  esac
  h=$(eta_hist "$s") && { echo "$h"; return; }
  eta_default "$s"
}

eta_tag() {  # how firm is this stage's estimate
  case "$1" in
    coverage)  [ "${COV:-1}" != 1 ] && { echo "(off: COV=0)"; return; }; echo "(cap)"; return ;;
    sequences) [ "${STATEFUL:-1}" = 0 ] && { echo "(off: STATEFUL=0)"; return; } ;;
    rootcause) [ "${RCTRIAGE:-1}" = 0 ] && { echo "(off: RCTRIAGE=0)"; return; } ;;
    nonnet) echo "(starts campaigns; they run next to dispatch)"; return ;;
    nonnet_wait) [ "${NET:-1}" = 0 ] && { echo "(budget)"; return; } ;;
    baseline|dispatch|multinode) echo "(budget)"; return ;;
  esac
  eta_hist "$1" >/dev/null 2>&1 && echo "(measured, this firmware)" || echo "(~guess, refined next run)"
}

# Prints the up-front schedule and sets ETA_TOTAL / ETA_NSTAGES / RUN_START for eta_tick.
eta_plan() {
  [ "${ETA:-1}" = 0 ] && return 0
  local s e cum=0
  ETA_EST=()
  ETA_NSTAGES=0; for s in $STAGES; do ETA_NSTAGES=$((ETA_NSTAGES + 1)); done
  printf '\n==== plan: %d stages, SECS=%s ====\n' "$ETA_NSTAGES" "$SECS"
  for s in $STAGES; do
    e=$(eta_est "$s"); cum=$((cum + e)); ETA_EST+=("$e")
    printf '  %-12s ~%-8s %s\n' "$s" "$(eta_fmt "$e")" "$(eta_tag "$s")"
  done
  ETA_TOTAL=$cum
  RUN_START=$(date +%s); ETA_IDX=0
  printf '  %s\n' "----------------------------------------"
  printf '  estimated total: ~%s   finish ~%s\n\n' "$(eta_fmt "$cum")" "$(eta_finish "$cum")"
}

# Called by mark() at each stage boundary: records the PREVIOUS stage's actual time into
# persistent history, then prints a live progress line for the stage now starting.
# $1 = name of the stage now starting ("" at the final flush -- nothing to report, skip).
eta_tick() {
  [ "${ETA:-1}" = 0 ] && return 0
  [ -n "$1" ] || return 0
  [ "${ETA_TOTAL:-0}" -gt 0 ] || return 0
  ETA_IDX=$(( ${ETA_IDX:-0} + 1 ))
  if [ -z "${ETA_ARCH_SEEN:-}" ] && [ -n "${ARCH_UNSUPPORTED:-}" ] && [ "${ARCH_UNSUPPORTED:-}" != none ]; then
    ETA_ARCH_SEEN=1                              # the arch stage found stages this CPU cannot run: re-plan the rest
    local s; ETA_EST=(); for s in $STAGES; do ETA_EST+=("$(eta_est "$s")"); done
  fi
  local i rem=0 el
  el=$(( $(date +%s) - ${RUN_START:-$(date +%s)} )); [ "$el" -lt 0 ] && el=0
  for (( i = ETA_IDX - 1; i < ${#ETA_EST[@]}; i++ )); do rem=$(( rem + ETA_EST[i] )); done   # this stage + the rest
  printf '\033[1;35m[eta]\033[0m stage %d/%d %s | elapsed %s | remaining ~%s | total ~%s | finish ~%s\n' \
    "$ETA_IDX" "${ETA_NSTAGES:-0}" "$1" "$(eta_fmt "$el")" "$(eta_fmt "$rem")" \
    "$(eta_fmt $(( el + rem )))" "$(eta_finish "$rem")"
}

eta_done() {   # one line at the end: real time vs. the first estimate
  [ "${ETA:-1}" = 0 ] && return 0
  [ "${ETA_TOTAL:-0}" -gt 0 ] || return 0
  printf '\033[1;35m[eta]\033[0m done in %s (first estimate ~%s)\n' \
    "$(eta_fmt $(( $(date +%s) - RUN_START )))" "$(eta_fmt "$ETA_TOTAL")"
}

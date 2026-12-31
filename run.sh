#!/usr/bin/env bash
# run.sh: one run of OUR engine on one firmware image. Fully offline, no root, one container.
#
#   ./run.sh <firmware.bin> [secs] [tag ...]
#
# Default (no tag): our whole engine on all CPUs, for `secs` seconds (default 3600) per target:
#   - the web server of the image (network-facing): layers 1-4 (dispatch), triage, root cause;
#   - every non-network binary the image has (unmkpkg = firmware package parser, chkntfs = USB NTFS checker),
#     with the structure-aware mutators, at the same time, one core each. The web server gets the other cores.
# then the findings (Output/<RUN>/<firmware>-<N>core/findings/) and the metrics (.../metrics/).
#
# Tags (any order; they change what this one run does):
#   baseline    stock AFL++ (qemu mode) instead of our engine, on the same targets, budget and cores
#   network     only the web server           nonnet   only the non-network binaries
#   llm         add seeds from the local LLM (engine/llm_seeds; model files are in the repo; GoAhead-style servers)
#   multinode   deterministic multi-node engine (engine/distributed/) instead of dispatch
#   persist     dispatch in AFL++ qemuafl persistent mode (harness/persistent_mode/) instead of fork mode: same layers 1-4,
#               about 1.8x the execs/s on AC15; TIMEOUT_MS (default 200) and CMPLOG (default 0) apply
#   cgi | nvram | flash   force a target adapter (harness/adapters/<adapter>/); normally detect picks it:
#               cgi = the web server runs a CGI program; nvram = nvram-config web server with Basic auth;
#               flash = the web server reads its settings from a flash image
#   patchdiff   full run, then compare with an earlier run of the OLD firmware: PREV=<its output folder>
#   diffonly    no fuzzing: unpack detect bootcheck patchdiff (PREV needed)
#   stage names (unpack arch detect bootcheck static interfaces mutator sequences gradient dispatch coverage triage rootcause
#               summary result; the older names layer2 layer2b layer3 stateful layer4 rctriage are accepted too):
#               run only those stages, on the newest run of this firmware (or RUN=<name>)
# Comparison of ours against stock AFL++ with the same budget and cores: ./compare.sh <firmware> [secs]
#
# Where it runs: on a host, `./run.sh` starts the image ($UNIFIRM_IMAGE, default unifirm:1.0) itself: one container,
# --network none, your user id, the code folder read-only at /work, ./Output (or $OUTPUT) at /out, the firmware's
# folder at /fw. Inside the image (IN_IMAGE=1, as the judge starts it) the stages run directly:
#   docker run --rm --network none --user $(id -u):$(id -g) -v <fw folder>:/fw:ro -v <out folder>:/out unifirm:1.0 /fw/x.bin [secs] [tags]
#
#   stage      work folder          code                                                   what you get
#   unpack     0_unpack/rootfs      extraction/unpack_firmware.sh                         extracted root file system
#   arch       0_unpack/arch.env    harness/architecture/detect_arch.py: CPU family/ABI/endianness/MIPS16 from the ELF
#                                   files, QEMU user binary + AFL++ QEMU runner of that family, stages it can run,
#                                   local-input targets (harness/architecture/targets.py); stages it cannot run are
#                                   reported UNSUPPORTED (metrics/unsupported_stages.csv), never as passed
#   detect     0_unpack/target.env  harness/web_harness/detect_target.py (+ adapter detect.py)  web server, modules, profile
#   bootcheck  0_unpack/bootcheck.* the web server under the harness, one GET /             stops here if it does not answer
#   static     1_static/     engine/static_analysis                                        grammar.json, sinks.json, dict.txt
#   interfaces 1_static/l2b/ engine/interface_recovery/recover.py (L2B=0 off)                real routes + form fields: grammar,
#                                   dict and seeds the engine uses (GoAhead-style servers; others: one line, skipped)
#   mutator    2_mutator/    engine/mutator (make + enrich_seeds.py)               dispatch_mutator.so, seeds/
#   sequences  2_mutator/stateful/  engine/stateful (STATEFUL=0 off; STATEFUL_SECS cap, default 600)  multi-request seeds
#   llm        2_mutator/llm/     engine/llm_seeds (tag llm)              seeds that add coverage
#   gradient   3_gradient/   engine/gradient_feedback/libdispatch_grad.uclibc.so (prebuilt)  the gradient shim
#   nonnet     8_nonnet/<target>/   engine/non_network/run_nonnet.sh (unmkpkg, ntfs; ARM) or run_local.sh (adapters of
#                                   other architectures, e.g. jsonfilter on MIPS), started next to the engine; waited for at the end
#   netsvc     8_netsvc/<target>/   engine/netsvc/run_netsvc.sh: network daemons of MIPS images (odhcp6c, dnsmasq, uhttpd)
#                                   fed through the network-input shim harness/netin (after the non-network campaigns,
#                                   at most CORES at a time); not run on ARM images (their web server is the engine)
#   baseline   4_baseline/          harness/web_harness/run_raw_baseline.sh (tag baseline)      stock qemuafl
#   dispatch   5_dispatch/          harness/web_harness/run_dispatch.sh (layers 1-4)            our engine
#   multinode  5_dispatch(_bsp)/    engine/distributed (tag multinode)                   BSP campaign, AFL-style export
#   coverage   5c_coverage/         engine/coverage (cov.so replay, COV=0 off)       metrics/real_coverage.json: % of
#                                   server code that ran, route handlers entered, sinks reached (COV_SECS, COV_MAX caps)
#   triage     6_triage/            harness/web_harness/triage_crashes.py + segloc.so           deduplicated, classified crashes
#   rootcause  7_rootcause/          triage/root_cause/rctriage.py (RCTRIAGE=0 off)           root cause per finding
#   summary    metrics/summary.txt                                                          campaign numbers
#   result     findings/, metrics/  triage/reporting/make_reports.py + finalize.py            the evidence bundles
#   patchdiff  10_patchdiff/, patchdiff/  triage/patch_diff/patchdiff.py                     old vs new: fixed / still vulnerable / regression
#
# Output: Output/<RUN>/<firmware name>-<N>core/
#   findings/<id>_<target>_<where>/  poc.raw (minimal input), repro.sh, finding.txt, crash_input.raw, extra/
#   findings.csv       one line per finding (class, CWE, auth, prior art, ...)
#   metrics/           run_info.txt, stage_times.csv, summary.txt, engine.csv, coverage_*.csv, hardware.json, row.csv
#   rootcause/ README.txt REPORT.md   work/ (the working folder of every stage)
#   RUN = run folder name (default: start time). OUTPUT=/path changes the base folder. Tables of all runs:
#   <base>/<RUN>/RESULTS.csv, <base>/ALL_RESULTS.csv; root-cause registry: <base>/registry.json.
#
# Settings (env): PREV (patchdiff: output folder of the old firmware's run), PATCHDIFF_SECS, PATCHDIFF_REPLAY_TIMEOUT, CORES (default: all CPUs of the container), CPUSET (host: docker --cpuset-cpus), BASELINE=raw|raw_cmplog|fair,
#   STATEFUL_SECS, STATE_GATE=1 (AC15 V15.03.05.18 only), STATEFUL=0, RCTRIAGE=0, CVESET=1, FEEDBACK=<earlier output>,
#   MAX_HANDLERS (llm), BSP_NODES BSP_SHARDS BSP_EPOCHS BSP_BUDGET BSP_SEED COMPCOV (multinode), NONNET_SECS,
#   NONNET_LANDLOCK=auto|require|off (non-network jail), NETSVC_SECS (budget of each network-service campaign, default secs),
#   SCHED CMPLOG HARNESS_OVERFLOW_ORACLE UNIFIRM_INST_INCLUDE,
#   L2B=0 (layer2b off: layer2's grammar/dict/seeds only), COV=0 (no coverage stage), COV_SECS (coverage replay time cap,
#   default 900), COV_MAX (inputs replayed per campaign, default 3000).
# Supported web targets: ARM32 little-endian uClibc images whose web server is one program on a socket. GoAhead gets the
# original settings (PROFILE=goahead), others PROFILE=generic; detect and bootcheck stop with a reason otherwise.
# Architectures (arch stage): arm32le = the whole pipeline above. mips32le / mips32be (e.g. OpenWrt, MIPS16 soft-float
# musl) = unpack, arch, the local-input adapters of harness/architecture/targets.py (AFL++ QEMU campaign with the
# MIPS runner, crash replay, queue coverage, findings with CWE), summary, result; the web-server stages are ARM-only
# and are reported UNSUPPORTED with the reason. Other CPUs stop at the arch stage (exit 3). MIPS runners: /afl-mipsel,
# /afl-mips in the image (SAPTANG_AFL_PATH_MIPS32LE / SAPTANG_AFL_PATH_MIPS32BE override), built by
# harness/architecture/build-afl-qemu.sh; docs/MULTI_ARCH_INTEGRATION.md.
set -euo pipefail
cd "$(dirname "$0")"
P=$PWD

[ $# -ge 1 ] && [ -f "$1" ] || { sed -n '2,/^set -euo/p' "$0" | sed '$d'; exit 1; }
FW=$(readlink -f "$1")
UNIFIRM_IMAGE=${UNIFIRM_IMAGE:-unifirm:1.0}

# ---- host: run this very command inside the image (one container, no network, no root). The judge does the
# same with `docker run`; inside the image IN_IMAGE=1 is set and the stages run directly.
if [ -z "${IN_IMAGE:-}" ]; then
  command -v docker >/dev/null || { echo "docker not found (or run inside the image: docker run ... $UNIFIRM_IMAGE <firmware> ...)" >&2; exit 2; }
  docker image inspect "$UNIFIRM_IMAGE" >/dev/null 2>&1 || { echo "missing image $UNIFIRM_IMAGE: docker load < unifirm-1.0.tar.gz   (or: docker build -t $UNIFIRM_IMAGE .)" >&2; exit 2; }
  OUTH=${OUTPUT:-$P/Output}; mkdir -p "$OUTH"
  penv=()
  for v in CORES BASELINE OUR_SEEDS OUR_DICT OUR_ORACLES STATEFUL STATEFUL_SECS RCTRIAGE CVESET FEEDBACK STATE_GATE FACTORY_DEFAULTS L2B COV COV_SECS COV_MAX HEAP_ORACLE PERSIST TIMEOUT_MS PM_CNT \
           GETVALUE_CAP LLM MAX_HANDLERS MULTINODE NONNET BSP_NODES BSP_SHARDS BSP_EPOCHS BSP_BUDGET BSP_SEED COMPCOV SCHED CMPLOG \
           HARNESS_OVERFLOW_ORACLE UNIFIRM_INST_INCLUDE NONNET_SECS ADAPTER RUN PACT_LIMIT NONNET_LANDLOCK FINALIZE_SECS PATCHDIFF_SECS PATCHDIFF_REPLAY_TIMEOUT \
           SAPTANG_AFL_PATH_MIPS32LE SAPTANG_AFL_PATH_MIPS32BE AFL4M_DIR ETA CUSTOM_MUTATOR NETSVC_SECS; do
    [ -n "${!v+x}" ] && penv+=(-e "$v=${!v}")
  done
  shift
  pm=()
  if [ -n "${PREV:-}" ]; then
    [ -d "$PREV" ] || { echo "PREV is not a folder: $PREV" >&2; exit 3; }
    pm=(-v "$(readlink -f "$PREV")":/prev:ro -e PREV=/prev -e PREV_NAME="$(basename "$(readlink -f "$PREV")")")
  fi
  exec docker run --rm --network none --user "$(id -u):$(id -g)" ${CPUSET:+--cpuset-cpus "$CPUSET"} \
    -e IN_IMAGE=1 -e HOME=/tmp -e OUTPUT=/out "${penv[@]}" "${pm[@]}" \
    -v "$P":/work:ro -v "$OUTH":/out -v "$(dirname "$FW")":/fw:ro -w /work --entrypoint /work/run.sh "$UNIFIRM_IMAGE" "/fw/$(basename "$FW")" "$@"
fi
shift
[ "$P" = /work ] || { echo "inside the image the code must be at /work (it is at $P)" >&2; exit 2; }
ulimit -c 0
SECS=3600
case "${1:-}" in ''|*[!0-9]*) ;; *) SECS=$1; shift ;; esac
# tags (see the header): scope (network | nonnet), mode (baseline), add-ons (llm multinode), adapter, or stage names
. "$P/stages/manifest.sh"            # STAGE_ORDER + STAGE_WORKDIR: the one place the stage list lives
ORDER=$STAGE_ORDER
# wd <stage>: absolute path of the work folder a stage owns (empty if it owns none)
wd() { local d=${STAGE_WORKDIR[$1]:-}; [ -n "$d" ] && printf '%s' "$O/$d"; }
# logical-name view of the numbered work dirs: work/.by-name/<stage> -> ../<numbered>, so
# consumers need not hard-code the numbering. Hidden (dot) so it stays out of work/* globs.
link_stage_dirs() {
  mkdir -p "$O/.by-name" 2>/dev/null || return 0
  local s d
  for s in $STAGE_ORDER; do
    d=${STAGE_WORKDIR[$s]:-}; [ -n "$d" ] || continue
    ln -sfn "../$d" "$O/.by-name/$s" 2>/dev/null || true
  done
}
NET=1; NN=1; BASELINE_RUN=0; MULTI=0; LLM_ON=0; ONLY=""; PD=0
for a in "$@"; do
  case $a in   # earlier stage names still work
    layer2) a=static ;; layer2b) a=interfaces ;; layer3) a=mutator ;; stateful) a=sequences ;; layer4) a=gradient ;; rctriage) a=rootcause ;;
  esac
  case $a in
    network) NN=0 ;;
    nonnet) NET=0 ;;
    baseline) BASELINE_RUN=1 ;;
    llm) LLM_ON=1 ;;
    multinode|bsp) MULTI=1 ;;
    persist) PERSIST=1 ;;
    cgi|nvram|flash) ADAPTER=$a ;;
    patchdiff) PD=1 ;;
    diffonly) PD=1; ONLY="$ONLY unpack arch detect bootcheck" ;;
    unpack|arch|detect|bootcheck|static|interfaces|mutator|sequences|gradient|dispatch|coverage|netsvc|netsvc_wait|triage|rootcause|summary|result) ONLY="$ONLY $a" ;;
    *) echo "unknown tag: $a (see the header of run.sh)" >&2; exit 1 ;;
  esac
done
[ "${LLM:-0}" = 1 ] && LLM_ON=1
[ "${MULTINODE:-0}" = 1 ] && MULTI=1
[ "${NONNET:-}" = 0 ] && NN=0
if [ -n "$ONLY" ]; then WANT=" $ONLY "              # stage names: only those stages
else
  WANT=" unpack arch summary result "
  if [ "$NET" = 1 ]; then
    WANT="$WANT detect bootcheck static interfaces mutator gradient coverage triage rootcause netsvc netsvc_wait "
    if [ "$BASELINE_RUN" = 1 ]; then WANT="$WANT baseline "                 # stock AFL++ instead of our engine
    else
      WANT="$WANT sequences "; [ "$LLM_ON" = 1 ] && WANT="$WANT llm "
      [ "$MULTI" = 1 ] && WANT="$WANT multinode " || WANT="$WANT dispatch "
    fi
  fi
  [ "$NN" = 1 ] && WANT="$WANT nonnet nonnet_wait "
fi
[ "$PD" = 1 ] && WANT="$WANT patchdiff "
if [ "$PD" = 1 ] && { [ -z "${PREV:-}" ] || [ ! -d "$PREV" ]; }; then
  echo "patchdiff needs PREV=<output folder of an earlier run of the old firmware> (in the image: -v <folder>:/prev:ro -e PREV=/prev)" >&2; exit 3
fi
STAGES=""; for s in $ORDER; do case "$WANT" in *" $s "*) STAGES="$STAGES $s" ;; esac; done
# CPUs this container may use (cgroup quota, CPU affinity); all of them unless CORES says otherwise
NCPU=$(nproc 2>/dev/null || echo 1)
if [ -r /sys/fs/cgroup/cpu.max ]; then
  read -r q pd < /sys/fs/cgroup/cpu.max || true
  case "${q:-max}" in max|'') ;; *) qc=$(( (q + pd - 1) / pd )); [ "$qc" -ge 1 ] && [ "$qc" -lt "$NCPU" ] && NCPU=$qc ;; esac
elif [ -r /sys/fs/cgroup/cpu/cpu.cfs_quota_us ]; then
  q=$(cat /sys/fs/cgroup/cpu/cpu.cfs_quota_us); pd=$(cat /sys/fs/cgroup/cpu/cpu.cfs_period_us)
  [ "$q" -gt 0 ] && { qc=$(( (q + pd - 1) / pd )); [ "$qc" -lt "$NCPU" ] && NCPU=$qc; }
fi
CORES=${CORES:-$NCPU}
case "$CORES" in ''|*[!0-9]*|0) echo "CORES must be a whole number >= 1" >&2; exit 1 ;; esac
CPUSET=${CPUSET:-}
ADAPTER=${ADAPTER:-}
case "$ADAPTER" in "") ;; cgi|nvram|flash) ;; *) echo "ADAPTER must be cgi, nvram or flash (empty = picked by detect)" >&2; exit 1 ;; esac

NAME=$(basename "$FW"); NAME=${NAME%.*}
ONAME=$NAME-${CORES}core         # one output folder per (firmware, cores) inside a run folder
T=${OUTPUT:-}                    # the judge mounts /out; else the code folder's Output/, else /tmp
if [ -z "$T" ]; then if [ -w /out ]; then T=/out; elif [ -w "$P" ]; then T=$P/Output; else T=/tmp/Output; fi; fi
mkdir -p "$T"; echo "output folder: $T"
if [ -z "${RUN:-}" ]; then
  case " $STAGES " in
    *" unpack "*) RUN=$(date +%Y-%m-%d_%H%M%S) ;;            # a new run: folder named after the start time
    *) RUN=$(cd "$T" && ls -d -- */"$ONAME" 2>/dev/null | sort | tail -n 1 | cut -d/ -f1) || true
       [ -n "$RUN" ] || { echo "no earlier run of $ONAME in $T: add the unpack stage, or give RUN=<run folder>" >&2; exit 1; } ;;
  esac
fi
OUT=$T/$RUN/$ONAME              # host path of this run's output: findings/, metrics/, work/
O=$OUT/work                     # working folders of the stages
MET=$OUT/metrics
mkdir -p "$O" "$MET"
link_stage_dirs                 # work/.by-name/<stage> -> numbered dir (logical view; output layout unchanged)
C=$O                            # (stage paths used to differ between host and container)
. "$P/harness/web_harness/baseline_modes.sh"
R=$C/0_unpack/rootfs
L2=$C/1_static
# layer2b (stage layer2b, L2B=1 default): real routes/fields grammar and dictionary for the fuzzing engine, when made
l2b_on() { [ "${L2B:-1}" = 1 ] && [ -f "$L2/l2b/grammar.json" ] && [ -f "$L2/l2b/dict.txt" ]; }
eng_grammar() { if l2b_on; then echo "$L2/l2b/grammar.json"; else echo "$L2/grammar.json"; fi; }
eng_dict() { if l2b_on; then echo "$L2/l2b/dict.txt"; else echo "$L2/dict.txt"; fi; }


# fb: run a command of a stage (we are inside the image already, so: directly). PROFILE=generic also gets the
# folders the server expects (HOST_DIRS from detect): a non-default daemon writes pid files and configs there.
fb() {
  if [ "${PROFILE:-}" = generic ]; then for d in ${HOST_DIRS:-}; do mkdir -p "$d" 2>/dev/null || true; done; fi
  "$@"
}
fresh() { rm -rf "$O/$1"; mkdir -p "$O/$1"; }
say() { printf '\n==== %s ====\n' "$*"; }

# target adapter (harness/adapters/<adapter>/profile.sh): only the differences, as hooks. None = default harness.
#   adapter_detect  adapter_harness_flags  adapter_engine_env  adapter_layer2  adapter_layer3  adapter_rctriage  BOOT_REQ  BOOT_OK_RE
BOOT_REQ='GET / HTTP/1.1\r\nHost: 192.168.0.1\r\n\r\n'
BOOT_OK_RE='^\[RESP\]HTTP/1'
load_adapter() {
  [ -n "${ADAPTER:-}" ] || return 0
  [ -f "$P/harness/adapters/$ADAPTER/profile.sh" ] || { echo "no adapter folder $P/harness/adapters/$ADAPTER" >&2; exit 1; }
  . "$P/harness/adapters/$ADAPTER/profile.sh"
}
load_adapter
# target.env (written by the detect stage) holds every target fact: TARGET, MODULES, PROFILE, ADAPTER, ...
need_target() {
  [ -f "$O/0_unpack/target.env" ] || { echo "no $O/0_unpack/target.env: run the detect stage first" >&2; exit 3; }
  . "$O/0_unpack/target.env"
  [ "$SERVER_KIND" = socket ] || { echo "UNSUPPORTED FIRMWARE: $NAME: $REASON" >&2; exit 3; }
  load_adapter
  state_gate_check
}
# STATE_GATE=1: engine/gradient_feedback/state_gate (value-dependent gradient gate). Its table was built from the AC15
# V15.03.05.18 httpd, so it is used only when this image's server has the same sha256 (else off, one log line).
SG_ON=
state_gate_check() {
  [ "${STATE_GATE:-0}" = 1 ] && [ -z "$SG_ON" ] || return 0
  SG_ON=no
  local want have; want=$(cut -d' ' -f1 "$P/engine/gradient_feedback/state_gate/out/httpd.sha256")
  have=$(sha256sum "$O/0_unpack/rootfs$TARGET" 2>/dev/null | cut -d' ' -f1)
  if [ "$PROFILE" = goahead ] && [ "$have" = "$want" ]; then SG_ON=yes
  else echo "STATE_GATE=1 ignored: the gate table is for AC15 V15.03.05.18 httpd only (this server: ${have:-?})" >&2; fi
}
# harness switches for non-GoAhead targets (all off for GoAhead = the original harness behaviour)
# Optional for every profile (default off = original behaviour):
#   GETVALUE_CAP=n     a config value longer than n bytes counts as never stored (GoAhead default 1499 = libCfm
#                      SetValue limit; GETVALUE_CAP=0 turns it off)
#   FACTORY_DEFAULTS=1   GoAhead: the image's factory settings (0_unpack/factory_defaults.txt) back GetValue
#   STATE_GATE=1       AC15 V15.03.05.18 only: gradient edge at a gated GetValue only when its guard holds
harness_env() {
  local cap=${GETVALUE_CAP-}
  [ "$PROFILE" = goahead ] && cap=${GETVALUE_CAP-1499}   # GoAhead libCfm SetValue refuses values > 1499 bytes
  [ "$cap" = 0 ] && cap=
  local o="${cap:+ HARNESS_GETVALUE_CAP=$cap}${AUTOFIX_FLAGS:+ $AUTOFIX_FLAGS}"
  if [ "$PROFILE" != generic ]; then
    # command-injection oracle: only a request value with a shell character that reaches the command counts
    # (the firmware's own "cfm post multiWAN ManualDown1\n" ends in a newline and gave false CWE-78)
    o=" HARNESS_ORACLE_TAINT=1$o"
    [ "$SG_ON" = yes ] && o="$o HARNESS_STATE_GATE=1"
    [ "${FACTORY_DEFAULTS:-0}" = 1 ] && [ -f "$O/0_unpack/factory_defaults.txt" ] && o="$o HARNESS_DEFAULTS_FILE=$C/0_unpack/factory_defaults.txt"
    [ -n "$o" ] && echo "${o# }"
    return 0
  fi
  local v=""; declare -F adapter_harness_flags >/dev/null && v=" $(adapter_harness_flags)"
  echo "HARNESS_NOPRIME=1 HARNESS_NVRAM=1 HARNESS_ORACLE_TAINT=1 HARNESS_FORK_PARENT=1 HARNESS_OWNER_RW=1${DEFAULTS_FILE:+ HARNESS_DEFAULTS_FILE=$DEFAULTS_FILE}$v$o"
}
target_env() {  # where the target is, for the engine, triage and replay
  echo "TARGET=$R$TARGET GUEST_LIBDL=$R$GUEST_LIBDL TARGET_ARGS=$(printf '%q' "$TARGET_ARGS") $(harness_env)"
}

# env for the layer1 run scripts: this run's rootfs, layer2 output, seeds and mutator.
engine_env() {
  local seeds=$C/2_mutator/seeds mut=$C/2_mutator/dispatch_mutator.so
  if [ -z "$(ls -A "$O/2_mutator/seeds" 2>/dev/null)" ]; then
    seeds=/work/engine/mutator/seeds; echo "WARNING: no per-firmware seeds, using AC15 seeds in engine/mutator/seeds (run the mutator stage)" >&2
  fi
  [ -f "$O/2_mutator/dispatch_mutator.so" ] || mut=/work/engine/mutator/dispatch_mutator.so
  local v pass=" CORES=$(web_cores)"
  for v in SCHED CUSTOM_MUTATOR CMPLOG HARNESS_OVERFLOW_ORACLE UNIFIRM_INST_INCLUDE; do
    [ -n "${!v:-}" ] && pass="$pass $v=${!v}"
  done
  [ -n "$CPUSET" ] && pass="$pass AFL_NO_AFFINITY=1"
  if declare -F adapter_engine_env >/dev/null; then pass="$pass$(adapter_engine_env)"; fi
  if [ "$PROFILE" = generic ] && [ -z "${UNIFIRM_INST_INCLUDE:-}" ]; then   # instrument the server's own modules
    local m inc=""; for m in $MODULES; do inc="$inc${inc:+,}$(basename "$m")"; done
    pass="$pass UNIFIRM_INST_INCLUDE=$inc"
  fi
  echo "$(target_env) ROOTFS=$R AFL_PATH=/afl AFL_SKIP_CPUFREQ=1 AFL_I_DONT_CARE_ABOUT_MISSING_CRASHES=1 \
GRAMMAR=$(eng_grammar) SINKS=$L2/sinks.json DICT=$(eng_dict) SEEDS=$seeds MUTATOR=$mut$pass"
}

# fuzzer_stats of one campaign, all instances together (CORES>1 gives one folder per instance).
# prints: instances run_time execs_done execs_per_sec edges_found corpus_count saved_crashes
stats_of() {
  compgen -G "$O/$1/*/fuzzer_stats" >/dev/null || { echo "0 0 0 0 0 0 0"; return; }
  awk -F' *: *' 'FNR==1{n++} {v[$1]=$2}
    $1=="run_time"{if($2>rt)rt=$2} $1=="execs_done"{ex+=$2} $1=="execs_per_sec"{eps+=$2}
    $1=="edges_found"{if($2>ed)ed=$2} $1=="corpus_count"{if($2>cc)cc=$2} $1=="saved_crashes"{cr+=$2}
    END{printf "%d %d %d %.2f %d %d %d\n", n, rt, ex, eps, ed, cc, cr}' "$O/$1"/*/fuzzer_stats
}
groups_of() {  # reproducible crash groups in one triage log ("[summary] groups: N  reproducible=R ...")
  sed -n 's/.*\[summary\] groups:.*reproducible=\([0-9]*\).*/\1/p' "$1" 2>/dev/null | tail -1 | grep . || echo 0
}
triage_run() {  # triage_run <log> <findings dir in container> <campaign dir in container>...
  local log=$1 fd=$2; shift 2
  fb bash -c "$(target_env) TARGET=$TARGET SEGLOC_LO=$CODE_LO SEGLOC_HI=$CODE_HI ROOTFS=$R QEMU=/usr/bin/qemu-arm-static \
    SEGLOC=/work/harness/web_harness/segloc.so FINDINGS_DIR=$fd TRIAGE_JOBS=$CORES python3 harness/web_harness/triage_crashes.py $*" > "$log" 2>&1 || true
}
# architecture of this image (arch stage: 0_unpack/arch.env); made on demand for runs from before the arch stage
arch_load() {
  [ -n "${ARCH_FAMILY:-}" ] && return 0
  [ -d "$O/0_unpack/rootfs" ] || return 0
  if [ ! -f "$O/0_unpack/arch.env" ] || [ ! -f "$O/0_unpack/arch.json" ]; then
    fb python3 -I harness/architecture/detect_arch.py "$R" "$O/0_unpack/arch.env" "$O/0_unpack/arch.json" > "$O/0_unpack/arch.log" 2>&1 || true
  fi
  [ -f "$O/0_unpack/arch.env" ] && . "$O/0_unpack/arch.env"
  return 0
}
# arch_gate <stage>: a stage this image's architecture cannot run is not run; it is reported UNSUPPORTED with the
# reason (log + metrics/unsupported_stages.csv), never as passed. arm32le: no stage is gated (original pipeline).
arch_gate() {
  local s=$1 v
  case " ${ARCH_UNSUPPORTED:-} " in *" $s "*) ;; *) return 1 ;; esac
  v=ARCH_REASON_$s
  say "$s: UNSUPPORTED on $ARCH_FAMILY"
  echo "$s: not run: ${!v:-no reason recorded}"
  [ -f "$MET/unsupported_stages.csv" ] || echo "stage,family,reason" > "$MET/unsupported_stages.csv"
  echo "$s,$ARCH_FAMILY,\"$(printf '%s' "${!v:-}" | tr '"' "'")\"" >> "$MET/unsupported_stages.csv"
  if [ "$s" = detect ] && [ -d "$O/0_unpack/rootfs" ]; then     # report only: which web server the image has
    fb python3 -I harness/web_harness/detect_target.py "$R" "$C/0_unpack/target.env" > "$O/0_unpack/detect.log" 2>&1 || true
    echo "detect (report only): $(grep -m1 -E 'REASON|TARGET' "$O/0_unpack/detect.log" 2>/dev/null || tail -n 1 "$O/0_unpack/detect.log")"
  fi
  return 0
}
# non-network / local-input targets of this image: "adapter:relative path" (harness/architecture/targets.py: the
# unmkpkg and ntfs adapters with the paths and order used before, ARM only; jsonfilter etc. on their validated profiles)
nn_targets() {
  arch_load
  [ -f "$O/0_unpack/arch.json" ] || return 0
  fb python3 -I harness/architecture/targets.py discover "$R" "$C/0_unpack/arch.json" 2>/dev/null || true
}
# network-service targets (harness/architecture/targets.py category network-service; MIPS images)
ns_targets() {
  arch_load
  [ -f "$O/0_unpack/arch.json" ] || return 0
  fb python3 -I harness/architecture/targets.py discover "$R" "$C/0_unpack/arch.json" network 2>"$O/8_netsvc/discover.log" || true
}
# fuzzer instances for the web server: all cores, minus one per non-network target that runs next to it
web_cores() {
  local nnn=0
  if [ "$NN" = 1 ] && [ "$NET" = 1 ] && [ -d "$O/0_unpack/rootfs" ]; then nnn=$(nn_targets | wc -l); fi
  echo $(( CORES > nnn ? CORES - nnn : 1 ))
}
camps() {  # campaign folders of this run (container paths): 4_baseline (if the baseline ran), 5_dispatch
  local e; for e in 4_baseline 5_dispatch; do [ -d "$O/$e" ] && printf ' %s' "$C/$e"; done; return 0
}
# metrics/stage_times.csv: wall time of every stage of this run (seconds)
[ -f "$MET/stage_times.csv" ] || echo "stage,seconds,finished_utc" > "$MET/stage_times.csv"
LAST=""; T0=0
mark() {
  if [ -n "$LAST" ]; then
    local secs=$(( $(date +%s) - T0 ))
    echo "$LAST,$secs,$(date -u +%Y-%m-%dT%H:%M:%SZ)" >> "$MET/stage_times.csv"
    declare -F eta_hist_append >/dev/null && eta_hist_append "$LAST" "$secs"   # persistent cross-run history
  fi
  LAST=$1; T0=$(date +%s)
  declare -F eta_tick >/dev/null && eta_tick "$1"   # live time-remaining line (ETA=0 to silence)
}

# ETA: estimate + live "time remaining / projected finish". History is persistent at
# $T/eta_history.csv (keyed by firmware sha256 + cores), not just this run's own metrics
# file, so repeat runs of the same firmware actually get a calibrated estimate. Pure
# instrumentation (reads/appends a history log, prints lines); disable with ETA=0.
# Sourcing is optional -- run.sh works without it.
FW_SHA="${FW_SHA:-}"
[ -n "$FW_SHA" ] || FW_SHA=$(sha256sum "$FW" 2>/dev/null | cut -d' ' -f1)
[ -f "$P/harness/eta.sh" ] && . "$P/harness/eta.sh"
declare -F eta_plan >/dev/null && eta_plan

# --- stage driver -----------------------------------------------------------
# Each stage body lives in stages/<name>.sh and is SOURCED here at loop level
# (not inside a function): sourcing in loop scope keeps `continue`, `exit`,
# variable assignments and nested function definitions behaving exactly as the
# old inline case arms did. (A wrapping function would turn an arm's `continue`
# into a runtime error and fall through -- see the commit message.)
for s in $STAGES; do
  case $s in netsvc|netsvc_wait) arch_load; [ "${ARCH_FAMILY:-arm32le}" = arm32le ] && continue ;; esac
  mark "$s"
  [ "$s" = unpack ] || [ "$s" = arch ] || arch_load
  if [ "$s" != unpack ] && [ "$s" != arch ] && arch_gate "$s"; then continue; fi
  f=$P/stages/$s.sh
  [ -f "$f" ] || { echo "unknown stage: $s" >&2; exit 1; }
  . "$f"
done
mark ""
declare -F eta_done >/dev/null && eta_done
echo; echo "output: $OUT"
# an image whose web stages cannot run on its architecture has only its local-input campaigns: if none of them ran
# (runner missing, launch rejected, ...), the run did not fuzz anything and must not end as a success
case " ${ARCH_UNSUPPORTED:-} " in *" dispatch "*)
  if { [ -d "$O/8_nonnet" ] || [ -d "$O/8_netsvc" ]; } && ! grep -qs ' rc=' "$O"/8_nonnet/*/nonnet.txt "$O"/8_netsvc/*/netsvc.txt; then
    echo "RUN FAILED: no campaign ran on this $ARCH_FAMILY image (web stages unsupported; every local-input and network-service campaign failed, see $MET/summary.txt)" >&2
    exit 5
  fi ;;
esac

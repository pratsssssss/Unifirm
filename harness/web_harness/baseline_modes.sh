# Baseline modes, sourced by run.sh. Decides how much of OUR help the baseline campaign gets.
# The engine (dispatch stage) is never changed by this file.
#
#   BASELINE=raw         (default) harness/web_harness/run_raw_baseline.sh: stock AFL++ qemu mode with nothing added:
#                        no CmpLog, no CompCov, no dictionary, one seed (harness/web_harness/raw_seeds), no crash oracles
#   BASELINE=raw_cmplog  harness/web_harness/run_baseline.sh: stock AFL++ qemu mode + CmpLog/CompCov, nothing from us:
#                        one generic seed, no dictionary, no crash oracles (the raw mode before 2026-12-05)
#   BASELINE=fair        harness/web_harness/run_baseline.sh: CmpLog/CompCov + our per-firmware seeds, our dictionary,
#                        our crash oracles
#
# Each help can also be set on its own (true/false), on top of raw_cmplog or fair:
#   OUR_SEEDS    true = layer3 seeds of this firmware (one valid request per endpoint)
#                false = harness/web_harness/raw_seeds/ (a single "GET / HTTP/1.1")
#   OUR_DICT     true = layer2 dict.txt (endpoint URLs, parameter names) via -x;  false = no dictionary
#   OUR_ORACLES  true = harness turns command injection (and over-long copies, if HARNESS_OVERFLOW_ORACLE
#                is set) into crashes;  false = only real SIGSEGV counts (HARNESS_NO_CMD_ORACLE=1)
# BASELINE=raw takes only OUR_ORACLES (its script has no seed or dictionary choice).
# Always on in every mode: the harness itself (the server cannot run without it), same time budget and
# cores, and adapter start-up settings (e.g. the nvram adapter's AFL_ENTRYPOINT).
#
# Example: BASELINE=raw_cmplog OUR_DICT=true ./run.sh fw.bin 3600   (raw_cmplog, but with our dictionary)

BASELINE=${BASELINE:-raw}
case "$BASELINE" in
  raw|raw_cmplog) _d=false ;;
  fair) _d=true ;;
  *) echo "BASELINE must be raw, raw_cmplog or fair" >&2; exit 1 ;;
esac
OUR_SEEDS=${OUR_SEEDS:-$_d}; OUR_DICT=${OUR_DICT:-$_d}; OUR_ORACLES=${OUR_ORACLES:-$_d}
for _v in OUR_SEEDS OUR_DICT OUR_ORACLES; do
  case "${!_v}" in true|false) ;; *) echo "$_v must be true or false" >&2; exit 1 ;; esac
done
# one line for logs, RESULT/run_info.txt and ALL_RESULTS.csv
baseline_desc() {
  if [ "$BASELINE" = raw ]; then echo "raw(cmplog=false,seeds=false,dict=false,oracles=$OUR_ORACLES)"
  else echo "$BASELINE(seeds=$OUR_SEEDS,dict=$OUR_DICT,oracles=$OUR_ORACLES)"; fi
}
# which layer1 script runs the baseline campaign
baseline_script() {
  if [ "$BASELINE" = raw ]; then echo harness/web_harness/run_raw_baseline.sh; else echo harness/web_harness/run_baseline.sh; fi
}

# extra env for the baseline campaign, appended after engine_env (later values win)
baseline_env() {
  local e=""
  [ "$BASELINE" = raw ] && e="$e RAWSEEDS=/work/harness/web_harness/raw_seeds"
  [ "$OUR_SEEDS" = true ]   || e="$e SEEDS=/work/harness/web_harness/raw_seeds"
  [ "$OUR_DICT" = true ]    || e="$e DICT=/nonexistent"           # run_baseline.sh adds -x only for a real file
  [ "$OUR_ORACLES" = true ] || e="$e HARNESS_NO_CMD_ORACLE=1 HARNESS_NO_OVERFLOW_ORACLE=1 HARNESS_OVERFLOW_ORACLE=0"
  echo "$e"
}

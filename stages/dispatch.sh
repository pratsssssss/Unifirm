# stage: dispatch  (sourced by run.sh inside the stage loop; relies on run.sh's env)
# shellcheck shell=bash

      need_target
      say "dispatch: layers 1-4, 60s + ${SECS}s, $(web_cores) core(s)"; fresh 5_dispatch
      echo "$SECS" > "$O/5_dispatch/budget_secs.txt"
      echo "${SG_ON:-no}" > "$O/5_dispatch/state_gate.txt"
      if [ "${PERSIST:-0}" = 1 ]; then
        # tag persist: same layers 1-4, AFL++ qemuafl PERSISTENT mode (harness/persistent_mode): one process serves many
        # inputs, its memory/fds/signals restored after each one. Defaults 200 ms timeout, CmpLog off (tested).
        echo "persistent" > "$O/5_dispatch/engine.txt"
        say "  (persistent mode: ${SECS}s, timeout ${TIMEOUT_MS:-200} ms, CmpLog ${CMPLOG:-0})"
        fb bash -c "$(engine_env) TIMEOUT_MS=${TIMEOUT_MS:-200} CMPLOG=${CMPLOG:-0} PM_BUILD=$C/5_dispatch/pm_build DURATION=$SECS \
          OUT=$C/5_dispatch MODE=persist bash harness/persistent_mode/run_persistent.sh" 2>&1 | tee "$O/5_dispatch/run.log" | tail -n 6
        compgen -G "$O/5_dispatch/*/fuzzer_stats" >/dev/null || { echo "persist: campaign failed, see $O/5_dispatch/run.log" >&2; exit 5; }
      else
        fb bash -c "$(engine_env) DURATION=$SECS OUT=$C/5_dispatch bash harness/web_harness/run_dispatch.sh" 2>&1 | tee "$O/5_dispatch/run.log" | tail -n 5
      fi 

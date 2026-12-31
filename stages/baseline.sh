# stage: baseline  (sourced by run.sh inside the stage loop; relies on run.sh's env)
# shellcheck shell=bash

      need_target
      # run_dispatch.sh fuzzes 60 s (stability check) + DURATION; give the baseline the same wall time.
      say "baseline $(baseline_desc): stock qemuafl, $((SECS + 60))s, $(web_cores) core(s)"; fresh 4_baseline
      echo "$SECS" > "$O/4_baseline/budget_secs.txt"
      baseline_desc > "$O/4_baseline/baseline_mode.txt"
      fb bash -c "$(engine_env)$(baseline_env) DURATION=$((SECS + 60)) OUT=$C/4_baseline bash $(baseline_script)" 2>&1 | tee "$O/4_baseline/run.log" | tail -n 5 

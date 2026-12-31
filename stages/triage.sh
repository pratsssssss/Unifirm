# stage: triage  (sourced by run.sh inside the stage loop; relies on run.sh's env)
# shellcheck shell=bash

      need_target
      say "triage crashes"; fresh 6_triage; mkdir -p "$O/6_triage/by_engine"
      # load map of the guest, same preload as triage's replay (used by triage/reporting/make_reports.py)
      fb bash -c "$(target_env) timeout -s KILL 60 qemu-arm-static -L $R -E HARNESS_DUMPMAPS=$C/6_triage/guest_maps.txt \
        -E LD_PRELOAD=$R$GUEST_LIBDL:/work/harness/web_harness/segloc.so:/work/harness/web_harness/libharness.so:/work/engine/gradient_feedback/libdispatch_grad.uclibc.so \
        $R$TARGET $TARGET_ARGS </dev/null" >/dev/null 2>&1 || true
      # all crashes together = the findings. SEGLOC=harness/web_harness/segloc.so records the faulting PC and the caller PC.
      triage_run "$O/6_triage/triage.log" "$C/6_triage/findings" $(camps)
      tail -n 12 "$O/6_triage/triage.log"
      # each campaign alone, only to count its own distinct crash groups for the comparison table
      for e in 4_baseline 5_dispatch; do
        [ -d "$O/$e" ] || continue
        if ! compgen -G "$O/$e/*/crashes/id:*" >/dev/null; then
          echo "[summary] groups: 0  reproducible=0  flaky=0   (no crash files)" > "$O/6_triage/by_engine/$e.log"
        elif [ "$(camps)" = " $C/$e" ]; then
          # the only campaign: the combined triage above read exactly these crash files, same result
          cp "$O/6_triage/triage.log" "$O/6_triage/by_engine/$e.log"
        else
          triage_run "$O/6_triage/by_engine/$e.log" "$C/6_triage/by_engine/$e" "$C/$e"
        fi
      done 

# stage: nonnet  (sourced by run.sh inside the stage loop; relies on run.sh's env)
# shellcheck shell=bash

      # non-network binaries of the image (engine/non_network/, team code): unmkpkg (firmware package parser) and
      # chkntfs (USB NTFS checker). One campaign each, one core each, started now so they run next to the web
      # server campaign; nonnet_wait collects them. Mode: ours (their structure-aware mutator + AFL++ havoc) or,
      # with the baseline tag, stock AFL++ (same flags, seeds, jail, budget). No root: engine/non_network/jail.
      [ -d "$O/0_unpack/rootfs" ] || { echo "no rootfs: run the unpack stage first" >&2; exit 3; }
      say "non-network targets ($([ "$BASELINE_RUN" = 1 ] && echo baseline || echo ours), ${NONNET_SECS:-$SECS}s each)"
      fresh 8_nonnet; NN_PIDS=""
      nnmode=ours; [ "$BASELINE_RUN" = 1 ] && nnmode=baseline
      for t in $(nn_targets); do
        a=${t%%:*}; tp=${t#*:}
        echo "$a: /$tp"
        ( bash engine/non_network/run_nonnet.sh "$a" "$R/$tp" "$R" "$O/8_nonnet/$a" "${NONNET_SECS:-$SECS}" "$nnmode" > "$O/8_nonnet/$a.log" 2>&1 ) &
        NN_PIDS="$NN_PIDS $!"
      done
      [ -n "$NN_PIDS" ] || echo "no non-network / local-input target in this image (harness/architecture/targets.py; arch: ${ARCH_FAMILY:-?})" 

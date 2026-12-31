# stage: netsvc  (sourced by run.sh inside the stage loop; relies on run.sh's env)
# shellcheck shell=bash

      # network daemons of MIPS images (engine/netsvc/run_netsvc.sh), one core each, at most CORES at a time (they
      # start after the non-network campaigns have finished, so the two kinds do not compete for CPUs)
      [ -d "$O/0_unpack/rootfs" ] || { echo "no rootfs: run the unpack stage first" >&2; exit 3; }
      say "network-service targets ($([ "$BASELINE_RUN" = 1 ] && echo baseline || echo ours), ${NETSVC_SECS:-$SECS}s each, at most $CORES at a time)"
      fresh 8_netsvc; NS_PIDS=""
      nsmode=ours; [ "$BASELINE_RUN" = 1 ] && nsmode=baseline
      for t in $(ns_targets); do
        a=${t%%:*}; tp=${t#*:}
        while [ "$(jobs -rp | wc -l)" -ge "$CORES" ]; do wait -n 2>/dev/null || true; done
        echo "$a: /$tp"
        ( bash engine/netsvc/run_netsvc.sh "$a" "$R/$tp" "$R" "$O/8_netsvc/$a" "${NETSVC_SECS:-$SECS}" "$nsmode" > "$O/8_netsvc/$a.log" 2>&1 ) &
        NS_PIDS="$NS_PIDS $!"
      done
      sed 's/^targets: /  /' "$O/8_netsvc/discover.log" 2>/dev/null || true
      [ -n "$NS_PIDS" ] || echo "no network-service target in this image (harness/architecture/targets.py; arch: ${ARCH_FAMILY:-?})"

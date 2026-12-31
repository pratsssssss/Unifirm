# stage: nonnet_wait  (sourced by run.sh inside the stage loop; relies on run.sh's env)
# shellcheck shell=bash

      if [ -n "${NN_PIDS:-}" ]; then
        say "non-network targets: waiting for the campaigns"
        for pid in $NN_PIDS; do wait "$pid" || true; done
        for f in "$O"/8_nonnet/*.log; do grep -h '^nonnet:' "$f" || echo "  $(basename "$f" .log): failed, see $f"; done
      fi 

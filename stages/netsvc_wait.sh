# stage: netsvc_wait  (sourced by run.sh inside the stage loop; relies on run.sh's env)
# shellcheck shell=bash

      if [ -n "${NS_PIDS:-}" ]; then
        say "network-service targets: waiting for the campaigns"
        for pid in $NS_PIDS; do wait "$pid" || true; done
        for f in "$O"/8_netsvc/*.log; do [ "$(basename "$f")" = discover.log ] && continue; grep -h '^netsvc:' "$f" || echo "  $(basename "$f" .log): failed, see $f"; done
      fi

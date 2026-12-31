# stage: summary  (sourced by run.sh inside the stage loop; relies on run.sh's env)
# shellcheck shell=bash

      say "summary"
      { for k in 4_baseline 5_dispatch; do
          [ -d "$O/$k" ] || continue
          read -r n rt ex eps ed cc cr <<< "$(stats_of $k)"
          printf '%-12s instances=%s run_time=%s execs_done=%s execs_per_sec=%s edges_found=%s corpus_count=%s saved_crashes=%s crash_groups=%s\n' \
            "$k" "$n" "$rt" "$ex" "$eps" "$ed" "$cc" "$cr" "$(groups_of "$O/6_triage/by_engine/$k.log")"
        done
        [ -d "$O/6_triage" ] && printf '%-12s %s\n' 6_triage "$(grep -E '^\[summary\] groups' "$O/6_triage/triage.log" 2>/dev/null || echo 'not run')"
        [ -f "$O/coverage.log" ] && grep -E '^real_cov' "$O/coverage.log"
        for f in "$O"/8_nonnet/*/nonnet.txt; do [ -f "$f" ] && cat "$f"; done
        for f in "$O"/8_nonnet/*/coverage.txt; do [ -f "$f" ] && echo "$(basename "$(dirname "$f")") coverage: $(cat "$f")"; done
        for f in "$O"/8_netsvc/*/netsvc.txt; do [ -f "$f" ] && cat "$f"; done
        for f in "$O"/8_netsvc/*/coverage.txt; do [ -f "$f" ] && echo "$(basename "$(dirname "$f")") coverage: $(cat "$f")"; done
        [ -n "${ARCH_FAMILY:-}" ] && echo "arch: $ARCH_FAMILY profile=${ARCH_PROFILE:-?} mips16=${ARCH_MIPS16:-n/a} unsupported_stages=${ARCH_UNSUPPORTED:-none}"
        true
      } | tee "$MET/summary.txt" 

# stage: coverage  (sourced by run.sh inside the stage loop; relies on run.sh's env)
# shellcheck shell=bash

      # real coverage of the web campaign(s): replay the final queue under cov.so (engine/coverage/real_coverage.sh)
      need_target
      if [ "${COV:-1}" != 1 ]; then echo "coverage: off (COV=0)"; continue; fi
      ks=""; for k in 4_baseline 5_dispatch; do compgen -G "$O/$k/*/queue/id:*" >/dev/null && ks="$ks $k"; done
      [ -n "$ks" ] || { echo "coverage: no campaign queue to replay"; continue; }
      say "coverage: replay the final queue under cov.so (cap ${COV_SECS:-900}s, ${COV_MAX:-3000} inputs per campaign)"
      fb env ROOTFS="$R" TARGET="$TARGET" GUEST_LIBDL="$GUEST_LIBDL" HARNESS_ENV="$(harness_env)" L2="$L2" \
        COV_SECS="${COV_SECS:-900}" COV_MAX="${COV_MAX:-3000}" JOBS="$CORES" \
        bash engine/coverage/real_coverage.sh "$O" "$MET" $ks 2>&1 | tee "$O/coverage.log" | grep -E '^(real_cov|coverage:)' || true 

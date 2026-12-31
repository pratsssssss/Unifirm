# stage: patchdiff  (sourced by run.sh inside the stage loop; relies on run.sh's env)
# shellcheck shell=bash

      say "patchdiff: $NAME against the older run in PREV"
      [ -n "${PREV:-}" ] && [ -d "$PREV" ] || { echo "patchdiff needs PREV=<output folder of an earlier run of the old firmware>" >&2; exit 3; }
      need_target; fresh 10_patchdiff
      { printf 'ROOTFS=%s\nTARGET=%s\nGUEST_LIBDL=%s\nTARGET_ARGS=%s\nHOST_DIRS=%s\nPROFILE=%s\n' "$R" "$TARGET" "$GUEST_LIBDL" "$TARGET_ARGS" "${HOST_DIRS:-}" "$PROFILE"
        printf 'HARNESS_ENV=%s\n' "$(harness_env)"; } > "$O/replay.env"
      fb python3 -I triage/patch_diff/patchdiff.py --old "$PREV" --new "$OUT" --work "$O/10_patchdiff" --out "$OUT/patchdiff" --code "$P" --old-name "${PREV_NAME:-}" \
        2>&1 | tee "$O/10_patchdiff/patchdiff.log" | tail -n 15
      cp "$OUT/patchdiff/summary.txt" "$MET/patchdiff.txt" 2>/dev/null || true 

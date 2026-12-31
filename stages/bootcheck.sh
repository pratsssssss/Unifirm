# stage: bootcheck  (sourced by run.sh inside the stage loop; relies on run.sh's env)
# shellcheck shell=bash

      need_target
      say "boot check: $TARGET answers ${BOOT_REQ%% HTTP*} under the harness"
      boot_try() {
        fb bash -c "printf '$BOOT_REQ' | env HARNESS_NOPRIME=1 HARNESS_RESP=1 $(harness_env) \
            timeout -s KILL 30 qemu-arm-static -L $R -E LD_PRELOAD=$R$GUEST_LIBDL:/work/harness/web_harness/libharness.so $R$TARGET $TARGET_ARGS" \
          > "$O/0_unpack/bootcheck.log" 2>&1 || true
        grep -aqE "$BOOT_OK_RE" "$O/0_unpack/bootcheck.log"
      }
      # generic images: if the server does not answer, harness/web_harness/autofix.py tries one known fix per round (max 8)
      rounds=0
      until boot_try; do
        [ "$PROFILE" = generic ] && [ "$rounds" -lt 8 ] || break
        printf "$BOOT_REQ" > "$O/0_unpack/boot_request.raw"
        afrc=0; fb python3 -I harness/web_harness/autofix.py boot "$C/0_unpack/target.env" "$(harness_env)" "$C/0_unpack/boot_request.raw" \
          > "$O/0_unpack/autofix.last.log" 2>&1 || afrc=$?
        cat "$O/0_unpack/autofix.last.log" >> "$O/0_unpack/autofix.run.log"; grep '^autofix' "$O/0_unpack/autofix.last.log" || true
        [ "$afrc" = 0 ] || break
        need_target; rounds=$((rounds + 1))
      done
      if grep -aqE "$BOOT_OK_RE" "$O/0_unpack/bootcheck.log"; then
        grep -aE -m1 "$BOOT_OK_RE" "$O/0_unpack/bootcheck.log" | sed 's/^\[RESP\]//; s/^/answered: /' | tee "$O/0_unpack/bootcheck.txt"
      else
        echo "BOOT CHECK FAILED: $TARGET did not answer an HTTP request under the harness." >&2
        echo "  last lines of $O/0_unpack/bootcheck.log:" >&2; tail -n 8 "$O/0_unpack/bootcheck.log" | sed 's/^/    /' >&2
        exit 4
      fi 

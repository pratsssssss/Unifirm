# stage: interfaces  (sourced by run.sh inside the stage loop; relies on run.sh's env)
# shellcheck shell=bash

      # real routes (registration call) + form fields (getter call) from the stripped server: engine/interface_recovery/README.md
      need_target
      rm -rf "$L2/l2b"
      if [ "${L2B:-1}" != 1 ]; then echo "interfaces: off (L2B=0)"; continue; fi
      if [ -n "${ADAPTER:-}" ]; then echo "interfaces: skipped (adapter $ADAPTER adds its own routes)"; continue; fi
      say "interfaces: real routes + form fields ($TARGET)"; mkdir -p "$L2/l2b"
      wr=-; for d in webroot_ro webroot www; do [ -d "$R/$d" ] && { wr=$R/$d; break; }; done
      if fb python3 -I engine/interface_recovery/recover.py "$R$TARGET" "$L2" "$C/0_unpack/target.env" "$wr" "$L2/l2b" \
           > "$O/1_static/l2b.log" 2>&1 && [ -f "$L2/l2b/grammar.json" ]; then
        sed -n '2,7p' "$L2/l2b/report.txt"
      else
        echo "interfaces: $(tail -n 1 "$O/1_static/l2b.log") -- carrying on with the static grammar"
        rm -rf "$L2/l2b"
      fi 

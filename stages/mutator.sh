# stage: mutator  (sourced by run.sh inside the stage loop; relies on run.sh's env)
# shellcheck shell=bash

      if [ -f "$O/0_unpack/target.env" ]; then need_target; fi   # adapter hooks (adapter_layer3), if any
      say "mutator: structure-aware mutator + seeds"; fresh 2_mutator
      # build in the container's own /tmp, so parallel runs never write the same file in engine/mutator/
      fb sh -c "cp -r /work/engine/mutator /tmp/l3 && cd /tmp/l3 && make -B dispatch_mutator.so && cp dispatch_mutator.so $C/2_mutator/" \
        2>&1 | tee "$O/2_mutator/build.log" | tail -n 2
      # seeds from THIS firmware's grammar (deterministic templates, no LLM, offline)
      fb env NO_OLLAMA=1 python3 -I engine/mutator/enrich_seeds.py "$L2/grammar.json" "$C/2_mutator/seeds" \
        > "$O/2_mutator/seeds.log" 2>&1
      if l2b_on && [ -d "$L2/l2b/seeds" ]; then     # layer2b seeds (real routes, fields, login header) next to them
        for f in "$L2"/l2b/seeds/*; do [ -f "$f" ] && cp "$f" "$C/2_mutator/seeds/l2b_$(basename "$f")"; done
        echo "interface seeds added: $(ls "$L2/l2b/seeds" | wc -l)"
      fi
      echo "seeds: $(ls "$O/2_mutator/seeds" | wc -l) files in $O/2_mutator/seeds"
      if declare -F adapter_layer3 >/dev/null; then adapter_layer3; fi
      # FEEDBACK=<output folder of an earlier run of this firmware>: its rctriage feedback (near-miss seeds, culprit
      # parameter names) goes into this run's seeds and dictionary. Off by default.
      if [ -n "${FEEDBACK:-}" ]; then
        [ -d "$FEEDBACK/work" ] && FEEDBACK=$FEEDBACK/work     # an output folder: its stage folders are in work/
        fbd=$FEEDBACK/7_rootcause/feedback
        if [ -d "$fbd/seeds" ]; then
          cp "$fbd"/seeds/triage_* "$O/2_mutator/seeds/" 2>/dev/null || true
          if [ -f "$fbd/dict.txt" ] && [ -f "$O/1_static/dict.txt" ]; then
            grep -v '^triage_' "$O/1_static/dict.txt" > "$O/1_static/dict.tmp" || true
            grep '^triage_' "$fbd/dict.txt" >> "$O/1_static/dict.tmp" || true
            mv "$O/1_static/dict.tmp" "$O/1_static/dict.txt"
          fi
          echo "feedback from $FEEDBACK: $(ls "$fbd"/seeds/triage_* 2>/dev/null | wc -l) near-miss seeds, $(grep -c '^triage_' "$fbd/dict.txt" 2>/dev/null || echo 0) dictionary entries"
        else
          echo "FEEDBACK=$FEEDBACK: no $fbd/seeds (run the rootcause stage there first); ignored" >&2
        fi
      fi
      # control check (generic images): plain seeds must not crash, else the setup is wrong and every finding
      # would be fake. harness/web_harness/autofix.py replays up to 20 seeds and tries one fix per round.
      if [ "${PROFILE:-}" = generic ] && [ -n "$(ls -A "$O/2_mutator/seeds" 2>/dev/null)" ]; then
        for round in 1 2 3 4 5; do
          rc=0; fb python3 -I harness/web_harness/autofix.py control "$C/0_unpack/target.env" "$(harness_env)" "$C/2_mutator/seeds" \
            > "$O/2_mutator/control.log" 2>&1 || rc=$?
          grep '^autofix' "$O/2_mutator/control.log" || true
          [ "$rc" = 2 ] && { need_target; continue; }
          [ "$rc" = 0 ] && break
          echo "SETUP PROBLEM: most plain seeds crash under the harness and autofix found no fix (see $O/2_mutator/control.log)." >&2
          echo "  Findings from this setup would be fake, so the run stops here." >&2
          exit 4
        done
      fi 

# stage: rootcause  (sourced by run.sh inside the stage loop; relies on run.sh's env)
# shellcheck shell=bash

      need_target
      if [ "${RCTRIAGE:-1}" = 0 ]; then echo "rootcause: off (RCTRIAGE=0)"; continue; fi
      if [ "${ADAPTER:-}" = flash ]; then echo "rootcause: skipped (flash adapter is work in progress)"; continue; fi
      say "rootcause: root-cause triage"; fresh 7_rootcause
      if ! compgen -G "$O/[45]_*/*/crashes/id:*" >/dev/null; then
        echo "no crash files in 4_baseline/ or 5_dispatch/: nothing to triage" | tee "$O/7_rootcause/summary.md"; continue
      fi
      RT=$C/7_rootcause
      # adapter inputs (adapter hooks; default harness = the defaults below):
      #   routes.tsv   route -> handler (GoAhead: websFormDefine calls in httpd, triage/root_cause/routes.py)
      #   MODEL_API    config API that model.so logs/models: cfm (GetValue/SetValue), nvram, none
      #   MODEL_CFG    factory config key=value for the realistic config model ("" = none)
      #   PACT_LIMIT   instruction cap of one context replay: generic servers start slowly under the plugin (nvram
      #                httpd: > 300 M instructions before the first request), so they get 3e9
      RCT_MODEL_API=cfm; RCT_MODEL_CFG=$R/webroot_ro/default.cfg; RCT_ROUTE_PREFIX=/goform/
      RCT_LIMIT=${PACT_LIMIT:-$([ "$PROFILE" = generic ] && echo 3000000000 || echo 300000000)}
      if declare -F adapter_rctriage >/dev/null; then adapter_rctriage
      else fb python3 triage/root_cause/routes.py "$R$TARGET" "$RT/routes.tsv" > "$O/7_rootcause/routes.log" 2>&1 || true; fi
      [ -f "$O/7_rootcause/routes.tsv" ] || : > "$O/7_rootcause/routes.tsv"
      echo "routes: $(wc -l < "$O/7_rootcause/routes.tsv") route -> handler pairs; MODEL_API=$RCT_MODEL_API"
      fb sh triage/root_cause/build.sh "$R" "$RT/build" > "$O/7_rootcause/build.log" 2>&1         || { echo "rctriage: build FAILED (see $O/7_rootcause/build.log)" >&2; continue; }
      # same target command as triage and repro.sh (target_env); results in 7_rootcause/, registry shared by all runs
      fb bash -c "$(target_env) TARGET=$TARGET ROOTFS=$R CORE=/work QEMU=/usr/bin/qemu-arm-static SEGLOC=/work/harness/web_harness/segloc.so \
        L2=$L2 GRAMMAR=$L2/grammar.json SINKS=$L2/sinks.json DICT=$L2/dict.txt SEEDS_DIR=$C/2_mutator/seeds \
        MODULES='$MODULES' CODE_LO=$CODE_LO ROUTES_TSV=$RT/routes.tsv ROUTE_PREFIX=$RCT_ROUTE_PREFIX \
        MODEL_CFG=$RCT_MODEL_CFG MODEL_API=$RCT_MODEL_API RCT_BUILD=$RT/build RESULTS=$RT REGISTRY=$T/registry.json PACT_LIMIT=$RCT_LIMIT \
        ${CVESET:+CVESET=$RT/cveset} JOBS=\$(nproc) PYTHONPATH=/work/engine/static_analysis/_pylibs \
        bash -c '${CVESET:+python3 triage/root_cause/cveset.py $RT/cveset && }python3 triage/root_cause/rctriage.py$(for e in $(camps); do printf ' %s=%s' "${e##*_}" "$e"; done)'" \
        > "$O/7_rootcause/rctriage.log" 2>&1 || echo "rctriage: exit code $? (see $O/7_rootcause/rctriage.log)" >&2
      grep -E '^(Inputs|Input sources)' "$O/7_rootcause/summary.md" 2>/dev/null || tail -n 5 "$O/7_rootcause/rctriage.log" 

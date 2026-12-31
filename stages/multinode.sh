# stage: multinode  (sourced by run.sh inside the stage loop; relies on run.sh's env)
# shellcheck shell=bash

      # deterministic multi-node BSP engine (engine/distributed/), in place of dispatch (tag multinode).
      # Same layer 2/3/4 inputs as dispatch; exports an AFL-style 5_dispatch/ so triage, rctriage, summary and
      # result run unchanged. Knobs: BSP_NODES (=CORES) BSP_SHARDS BSP_EPOCHS BSP_BUDGET BSP_SEED COMPCOV=0.
      need_target
      say "multinode BSP: deterministic scale-out (${BSP_NODES:-$(web_cores)} worker(s), V=${BSP_SHARDS:-16}, epochs=${BSP_EPOCHS:-5}, budget=${BSP_BUDGET:-80})"
      fresh 5_dispatch; fresh 5_dispatch_bsp
      echo "$SECS" > "$O/5_dispatch/budget_secs.txt"
      echo "multinode" > "$O/5_dispatch/engine.txt"
      ( flock 9                                      # parallel runs: build engine/distributed/bin once
        if [ ! -x "$P/engine/distributed/bin/det_worker" ] || [ ! -f "$P/engine/distributed/bin/det_guest.so" ]; then
          fb env ROOTFS="$R" sh /work/engine/distributed/build.sh
        fi ) 9> "${TMPDIR:-/tmp}/dispatch_bsp_build.lock"
      local_seeds="$C/2_mutator/seeds"
      [ -n "$(ls -A "$O/2_mutator/seeds" 2>/dev/null)" ] || local_seeds="/work/engine/mutator/seeds"
      local_mut="$C/2_mutator/dispatch_mutator.so"
      [ -f "$O/2_mutator/dispatch_mutator.so" ] || local_mut="/work/engine/mutator/dispatch_mutator.so"
      local_dict="$(eng_dict)"
      [ -f "$O/1_static/dict.txt" ] || local_dict="/work/engine/static_analysis/out/dict.txt"
      # the pipeline's target facts: server path + launch args, harness env (adapter switches), fork-server entry
      bsp_args=(--target-relpath "$TARGET")
      for a in $TARGET_ARGS; do bsp_args+=("--target-arg=$a"); done     # "=": values like -S are not options
      for kv in $(harness_env); do bsp_args+=("--guest-env=$kv"); done
      ep=""; if declare -F adapter_engine_env >/dev/null; then ep=$(adapter_engine_env | sed -n 's/.*AFL_ENTRYPOINT=\([^ ]*\).*/\1/p'); fi
      [ -n "$ep" ] && bsp_args+=(--entrypoint "$ep")
      inc=""; if [ "$PROFILE" = generic ]; then for m in $MODULES; do inc="$inc${inc:+,}$(basename "$m")"; done; fi
      fb env PYTHONPATH=/work/engine ${inc:+UNIFIRM_INST_INCLUDE=$inc} python3 -m distributed.cli local \
        --core-dir /work --rootfs "$R" \
        --grammar "$(eng_grammar)" --sinks "$L2/sinks.json" --dict "$local_dict" \
        --mutator "$local_mut" --seeds-dir "$local_seeds" \
        --nodes "${BSP_NODES:-$(web_cores)}" --virtual-shards "${BSP_SHARDS:-16}" \
        --epochs "${BSP_EPOCHS:-5}" --exec-budget "${BSP_BUDGET:-80}" \
        --master-seed "${BSP_SEED:-UNIFIRM-BSP-2026}" \
        --state-dir "$C/5_dispatch_bsp" --afl-export-dir "$C/5_dispatch" \
        "${bsp_args[@]}" \
        $( [ "${COMPCOV:-1}" = "0" ] && echo --no-compcov ) \
        $( [ "${SCHED:-0}" = "1" ] && echo --dispatch-sched ) \
        --triage --verify > "$O/5_dispatch_bsp/run.log" 2>&1 || true
      grep -a '^\[local\] DONE\|^\[pact\]\|^\[verify\]' "$O/5_dispatch_bsp/run.log" || true
      compgen -G "$O/5_dispatch/*/fuzzer_stats" >/dev/null || { echo "multinode: campaign failed, see $O/5_dispatch_bsp/run.log" >&2; exit 5; }
      # their replay verifier re-runs sampled tasks and checks bit-identical results; a target that is not
      # deterministic under the BSP engine (seen with the nvram adapter) is reported here, the campaign output is kept
      if grep -aq 'AssertionError' "$O/5_dispatch_bsp/run.log"; then
        { echo "verify: FAILED"; grep -a 'AssertionError' "$O/5_dispatch_bsp/run.log" | tail -1; } | tee "$O/5_dispatch_bsp/verify.txt"
      else
        echo "verify: OK" > "$O/5_dispatch_bsp/verify.txt"
      fi 

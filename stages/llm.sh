# stage: llm  (sourced by run.sh inside the stage loop; relies on run.sh's env)
# shellcheck shell=bash

      need_target
      if [ "$PROFILE" != goahead ]; then echo "llm: skipped (GoAhead /goform images only; PROFILE=$PROFILE)"; continue; fi
      if [ ! -s engine/llm_seeds/model/qwen2.5-0.5b-instruct-q4_k_m.gguf ] || [ ! -x engine/llm_seeds/tools/llama.cpp/build/bin/llama-cli ]; then
        echo "llm: model or llama-cli missing in engine/llm_seeds (setup.sh there fetches them once, online)" >&2; continue
      fi
      say "llm: off-loop seed enrichment (local model, every candidate checked through the harness)"
      LM=2_mutator/llm; rm -rf "${O:?}/$LM"; mkdir -p "$O/$LM"
      fb bash -c "$(harness_env) ROOTFS=$R TARGET_REL=$TARGET GUEST_LIBDL_REL=$GUEST_LIBDL MODULES='$MODULES' \
          HARNESS_PRELOAD=/work/harness/web_harness/libharness.so GRAD_SO=/work/engine/gradient_feedback/libdispatch_grad.uclibc.so HTTPD=$R$TARGET \
          GRAMMAR=$L2/grammar.json SINKS=$L2/sinks.json LIVE_CORPUS=$C/2_mutator/seeds LLM_OUT=$C/$LM \
          STATEFUL_REQ_PARAMS=$C/2_mutator/stateful/out/req_params.json MAX_HANDLERS=${MAX_HANDLERS:-15} \
          bash engine/llm_seeds/run_enrich.sh" > "$O/$LM/llm.log" 2>&1 || echo "llm: exit code $? (see $O/$LM/llm.log)" >&2
      cp "$O/$LM"/accepted/* "$O/2_mutator/seeds/" 2>/dev/null || true
      grep -E 'PASS COMPLETE|final bar' "$O/$LM/llm.log" || tail -n 3 "$O/$LM/llm.log"
      echo "llm: $(ls "$O/$LM/accepted" 2>/dev/null | wc -l) accepted seeds added to $O/2_mutator/seeds" 

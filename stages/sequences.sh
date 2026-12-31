# stage: sequences  (sourced by run.sh inside the stage loop; relies on run.sh's env)
# shellcheck shell=bash

      need_target
      if [ "${STATEFUL:-1}" = 0 ]; then echo "sequences: off (STATEFUL=0)"; continue; fi
      if [ "$PROFILE" != goahead ]; then echo "sequences: skipped (GoAhead images only; PROFILE=$PROFILE)"; continue; fi
      [ -d "$O/2_mutator/seeds" ] || { echo "no $O/2_mutator/seeds: run the mutator stage first" >&2; exit 3; }
      say "sequences: request state machine -> multi-request sequence seeds"
      TM=2_mutator/stateful; rm -rf "${O:?}/$TM"; mkdir -p "$O/$TM"
      # engine/stateful: build its logging harness, then params -> endpoint profiles -> automaton -> seeds,
      # all on THIS run's rootfs and layer2 output (every run deterministic: qemu-user, no ASLR)
      fb timeout -k 10 "${STATEFUL_SECS:-600}" bash -c "export ROOTFS=$R STATEFUL_TARGET=$TARGET GUEST_LIBDL=$GUEST_LIBDL STATEFUL_OUT=$C/$TM \
          STATEFUL_HARN=$C/$TM/libharness_stateful.so L2=$L2 AFL_PATH=/afl QEMU=/usr/bin/qemu-arm-static \
          MODULES='$MODULES' PYTHONPATH=/work/engine/static_analysis/_pylibs:/work/engine/stateful && set -e && cd /work/engine/stateful
        bash build.sh $C/$TM/libharness_stateful.so && bash capture_maps.sh && python3 extract_params.py
        python3 infer_profile.py && python3 build_automaton.py && python3 relabel_valuedep.py" \
        > "$O/$TM/stateful.log" 2>&1 || { echo "stateful FAILED or over its time cap STATEFUL_SECS=${STATEFUL_SECS:-600} (see $O/$TM/stateful.log); seeds unchanged" >&2; tail -n 5 "$O/$TM/stateful.log" >&2; continue; }
      rm -rf "${O:?}/$TM/work"                                          # per-input maps, only a cache
      n=$(ls "$O/$TM/seeds" 2>/dev/null | wc -l)
      cp "$O/$TM/seeds/"*.bin "$O/2_mutator/seeds/" 2>/dev/null || true
      grep -E 'states|transitions|seeds written|value_dependent' "$O/$TM/stateful.log" | tail -n 4
      echo "stateful: $n sequence seeds added -> $(ls "$O/2_mutator/seeds" | wc -l) files in $O/2_mutator/seeds" 

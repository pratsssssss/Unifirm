# stage: static  (sourced by run.sh inside the stage loop; relies on run.sh's env)
# shellcheck shell=bash

      need_target
      say "static: static analysis ($MODULES)"; fresh 1_static
      # one extract per module (label = output name), then the merged maps; first module = the server
      fb sh -c "cd engine/static_analysis && export PYLIBS=\$PWD/_pylibs PARAM_GETTERS='$PARAM_GETTERS' && set -e
        set -- $LABELS; for m in $MODULES; do python3 -I extract_cgi.py $R/\$m \$1 $L2; shift; done
        set --; for l in $LABELS; do set -- \"\$@\" $L2/\$l.json; done
        python3 -I build_dispatch_maps.py \"\$@\" $L2" 2>&1 | tee "$O/1_static/layer2.log" | tail -n 3
      if declare -F adapter_layer2 >/dev/null; then adapter_layer2; fi 

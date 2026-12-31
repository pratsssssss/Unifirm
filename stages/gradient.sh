# stage: gradient  (sourced by run.sh inside the stage loop; relies on run.sh's env)
# shellcheck shell=bash

      say "gradient: the gradient shim"; fresh 3_gradient
      cp engine/gradient_feedback/libdispatch_grad.uclibc.so "$O/3_gradient/"
      file engine/gradient_feedback/libdispatch_grad.uclibc.so | tee "$O/3_gradient/info.txt" 

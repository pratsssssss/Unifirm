# stage: arch  (sourced by run.sh inside the stage loop; relies on run.sh's env)
# shellcheck shell=bash

      say "arch: CPU architecture, runtime and supported stages"
      [ -d "$O/0_unpack/rootfs" ] || { echo "no rootfs: run the unpack stage first" >&2; exit 3; }
      unset ARCH_FAMILY; rm -f "$MET/unsupported_stages.csv"
      if ! fb python3 -I harness/architecture/detect_arch.py "$R" "$C/0_unpack/arch.env" "$C/0_unpack/arch.json" 2>&1 | tee "$O/0_unpack/arch.log"; then
        echo "UNSUPPORTED FIRMWARE: $NAME (reason above; details in $O/0_unpack/arch.json)" >&2
        mark ""; exit 3
      fi
      . "$O/0_unpack/arch.env"
      [ "$ARCH_AFL_STATUS" = ok ] || echo "WARNING: AFL++ QEMU runner for $ARCH_FAMILY: $ARCH_AFL_STATUS (campaigns on this image will fail and say so)" >&2

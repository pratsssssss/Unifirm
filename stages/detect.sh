# stage: detect  (sourced by run.sh inside the stage loop; relies on run.sh's env)
# shellcheck shell=bash

      say "detect the web server"
      [ -d "$O/0_unpack/rootfs" ] || { echo "no rootfs: run the unpack stage first" >&2; exit 3; }
      # adapter: from a tag or ADAPTER=, else picked from the image (no manual step)
      if [ -z "$ADAPTER" ]; then
        if [ -f "$O/0_unpack/rootfs/htdocs/cgibin" ]; then ADAPTER=cgi                       # web server starts a CGI program
        elif [ -f "$O/0_unpack/rootfs/usr/lib/libacos_shared.so" ]; then ADAPTER=nvram       # nvram-config web server
        elif grep -qa 'fwup-ptn' "$FW"; then ADAPTER=flash                                   # flash partition table in the image
        fi
        [ -n "$ADAPTER" ] && { echo "adapter: $ADAPTER (picked from the image)"; load_adapter; }
      fi
      if declare -F adapter_detect >/dev/null; then
        # adapter: the shared detect first (its refusal can be expected, e.g. a CGI target), then the adapter's
        fb python3 -I harness/web_harness/detect_target.py "$R" "$C/0_unpack/target.env" 2>&1 | tee "$O/0_unpack/detect.log" || true
        adapter_detect || { echo "UNSUPPORTED FIRMWARE for ADAPTER=$ADAPTER: $NAME (reason above; details in $O/0_unpack/target.env)" >&2; exit 3; }
      else
        fb python3 -I harness/web_harness/detect_target.py "$R" "$C/0_unpack/target.env" 2>&1 | tee "$O/0_unpack/detect.log" \
          || { echo "UNSUPPORTED FIRMWARE: $NAME (reason above; details in $O/0_unpack/target.env)" >&2; exit 3; }
      fi 

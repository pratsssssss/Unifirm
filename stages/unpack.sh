# stage: unpack  (sourced by run.sh inside the stage loop; relies on run.sh's env)
# shellcheck shell=bash

      say "unpack $NAME"; fresh 0_unpack
      # container format first (extraction/formats.py: what the image IS; no CPU decision), then extraction
      fb python3 -I extraction/formats.py "$FW" "$C/0_unpack/firmware.json" | tee "$O/0_unpack/unpack.log"
      if fb python3 -I extraction/extract.py "$FW" "$R" "$C/0_unpack/extract" "$C/0_unpack/extract.json" 2>&1 | tee -a "$O/0_unpack/unpack.log"; [ -d "$R/bin" ]; then
        find "$O/0_unpack/extract" -type f \( -name '*.img' -o -name '*.bin' \) -delete 2>/dev/null || true   # layer copies: only a cache
      else
        # the extractor found no supported root file system: the original SquashFS carve, said so in the log
        echo "unpack: multi-format extractor found no root file system; trying the legacy SquashFS carve (extraction/unpack_firmware.sh)" | tee -a "$O/0_unpack/unpack.log"
        rm -rf "$R"
        fb bash extraction/unpack_firmware.sh "$FW" "$R" 2>&1 | tee -a "$O/0_unpack/unpack.log" | tail -n 3 \
          || echo "(unpack exit code ignored: unsquashfs exits 2 when it cannot create /dev nodes as non-root; files are complete)"
      fi

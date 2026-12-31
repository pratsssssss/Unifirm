# flash adapter, sourced by run.sh (ADAPTER=flash, or ADAPTER=flash in target.env).
# Only the differences from the default pipeline live here. See harness/adapters/flash/README.md.

# detect: harness/web_harness/detect_target.py ran first (PROFILE=generic); build the flash image from the firmware file
adapter_detect() {
  fb python3 -I harness/adapters/flash/detect.py "$R" "$C/0_unpack/target.env" "$FW" 2>&1 | tee -a "$O/0_unpack/detect.log"
  return "${PIPESTATUS[0]}"
}
# harness: answer the flash driver's read ioctl from the flash image
adapter_harness_flags() { echo "${FLASH_FILE:+HARNESS_FLASH=$FLASH_FILE}"; }

#!/usr/bin/env bash
# unpack_firmware.sh — extract the AC15 root filesystem from the .bin.
# Validated on US_AC15V1.0BR_V15.03.05.18: a SquashFS4/XZ image appended after
# the LZMA kernel. Finds the squashfs offset dynamically (no magic numbers),
# carves it, and unsquashes it. Reproducible, no binwalk version roulette.
#
#   ./unpack_firmware.sh US_AC15..._TD01.bin rootfs
set -euo pipefail
bin="${1:?usage: unpack_firmware.sh <firmware.bin> [outdir]}"
out="${2:-rootfs}"

# locate the SquashFS header ('hsqs' = little-endian squashfs magic)
off=$(python3 -I - "$bin" <<'PY'
import sys
data = open(sys.argv[1], "rb").read()
print(data.find(b"hsqs"))
PY
)
[ "$off" -ge 0 ] || { echo "no SquashFS ('hsqs') found in $bin" >&2; exit 1; }
echo "[unpack] squashfs at byte offset $off"

tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
dd if="$bin" of="$tmp/rootfs.sqfs" bs=1M iflag=skip_bytes skip="$off" status=none
file "$tmp/rootfs.sqfs"

rm -rf "$out"
unsquashfs -d "$out" -n "$tmp/rootfs.sqfs" >/dev/null
echo "[unpack] extracted -> $out/"
echo "[unpack] web attack surface:"
ls "$out/bin/httpd" "$out/bin/cfmd" "$out/lib/libCfm.so" 2>/dev/null || true
echo -n "[unpack] /goform handlers in httpd: "
strings "$out/bin/httpd" 2>/dev/null | grep -c '^/goform\|^form[SG]et\|^from[A-Z]' || echo "?"

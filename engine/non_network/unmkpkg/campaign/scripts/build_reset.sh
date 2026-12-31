#!/bin/sh
# build_reset.sh [output.so]   -- run on the HOST (not in the sandbox)
#
# Builds src/reset.c into a SEPARATE shared library, loaded by AFL++
# alongside (never merged into) unmkpkg_mutator.so. Same flags as P4.0.
# Default output: $NONNET_CAMPAIGN_DIR/mutator/reset.so, which campaign.sh loads
# as /mnt/mutator/reset.so inside the sandbox. Refuses to write inside a
# git work tree so the binary never lands in the repository.
set -eu
NONNET_DIR=$(cd "$(dirname "$0")/.." && pwd)
. "$NONNET_DIR/config/campaign.env"

OUT=${1:-$NONNET_CAMPAIGN_DIR/mutator/reset.so}
OUTDIR=$(dirname "$OUT")
mkdir -p "$OUTDIR"
if git -C "$OUTDIR" rev-parse --is-inside-work-tree >/dev/null 2>&1; then
  echo "build_reset.sh: refusing to write inside a git work tree: $OUTDIR" >&2
  exit 2
fi
${CC:-gcc} -O2 -Wall -Wextra -Werror -shared -fPIC -o "$OUT" "$NONNET_DIR/src/reset.c"
echo "built $OUT"

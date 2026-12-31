#!/bin/bash
# jail.sh <command...>   -- runs a campaign / replay command for ONE non-network target, without root.
# Replaces the old sandbox.sh (unshare + mount namespace + pivot_root), which needs privileges a container
# run without root does not have.
#
# Every target gets private folders (so the targets can run at the same time):
#   NONNET_MNT = the campaign folder $NONNET_CAMPAIGN_DIR (AFL++ output, logs)       NONNET_AT = AFL test-case folder
#   NONNET_W   = the target's scratch folder (wiped after every execution)       NONNET_T  = scratch for the scripts
# The command itself (afl-fuzz + the custom mutator) may write only there (Landlock, when the kernel has it).
# The target is further restricted by scripts/jail/afl-qemu-trace (Landlock + write guard).
set -eu
NONNET_DIR=$(cd "$(dirname "$0")/.." && pwd)
export HOME=${HOME:-/tmp}
. "$NONNET_DIR/config/campaign.env"
export NONNET_SCRIPTS_DIR="$NONNET_DIR/scripts"
[ -d "${NONNET_CAMPAIGN_DIR:-}" ] || { echo "jail.sh: NONNET_CAMPAIGN_DIR does not exist: ${NONNET_CAMPAIGN_DIR:-}" >&2; exit 2; }
: "${NONNET_JAIL_BIN:?jail.sh: NONNET_JAIL_BIN (folder with llrun and guard.so) not set}"
if git -C "$NONNET_CAMPAIGN_DIR" rev-parse --is-inside-work-tree >/dev/null 2>&1; then
  echo "jail.sh: refusing: NONNET_CAMPAIGN_DIR is inside a git work tree: $NONNET_CAMPAIGN_DIR" >&2; exit 2
fi
if [ -z "${NONNET_PRIV:-}" ]; then   # private scratch below /tmp (the reset helper insists on /tmp/...)
  NONNET_PRIV=$(mktemp -d /tmp/nonnet.XXXXXX)
  trap 'rm -rf "$NONNET_PRIV"' EXIT
fi
export NONNET_MNT="$NONNET_CAMPAIGN_DIR" NONNET_AT="$NONNET_PRIV/at" NONNET_W="$NONNET_PRIV/w" NONNET_T="$NONNET_PRIV/t" NONNET_PRIV
mkdir -p "$NONNET_AT" "$NONNET_W" "$NONNET_T"
export NONNET_JAIL_DIR="$NONNET_SCRIPTS_DIR/jail" NONNET_JAIL_BIN
export NONNET_GUARD_SO="${NONNET_GUARD_SO:-$NONNET_JAIL_BIN/guard.so}"
export TMPDIR="$NONNET_T"
case "${NONNET_LANDLOCK:-auto}" in
  off) exec "$@" ;;
  require) REQ=--require ;;
  *) REQ= ;;
esac
# no exec: the trap must remove the private scratch folder afterwards
"$NONNET_JAIL_BIN/llrun" --status "$NONNET_CAMPAIGN_DIR/containment.txt.campaign" $REQ \
  --rw "$NONNET_MNT" --rw "$NONNET_AT" --rw "$NONNET_W" --rw "$NONNET_T" -- "$@"

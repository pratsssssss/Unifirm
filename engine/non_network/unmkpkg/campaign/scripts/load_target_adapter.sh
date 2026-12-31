# Load the selected target's Bash argv/containment adapter.
: "${NONNET_TARGET_ADAPTER:=unmkpkg}"
case "$NONNET_TARGET_ADAPTER" in
  unmkpkg|ntfs) ;;
  *) echo "unsupported NONNET_TARGET_ADAPTER: $NONNET_TARGET_ADAPTER" >&2; return 2 ;;
esac
: "${NONNET_TARGET_ADAPTER_FILE:=$NONNET_DIR/targets/$NONNET_TARGET_ADAPTER.sh}"
[ -r "$NONNET_TARGET_ADAPTER_FILE" ] || { echo "missing target adapter: $NONNET_TARGET_ADAPTER_FILE" >&2; return 2; }
. "$NONNET_TARGET_ADAPTER_FILE"

# Bash argv and containment settings for the Paragon NTFS checker.
NONNET_TARGET_CWD=${NONNET_W:-/tmp/w}
NONNET_TARGET_RW_DIR=${NONNET_W:-/tmp/w}
NONNET_TARGET_RW_FILE=${NONNET_AT:-/tmp/at}/.cur_input
NONNET_TARGET_RESET_DIR=${NONNET_W:-/tmp/w}
NONNET_TARGET_RESET_MKDIR=x
NONNET_TARGET_VERDICT_CLASSIFIER=ntfs
NONNET_TARGET_ARG_ORDER=options-first
case "${NONNET_TARGET_MODE:-read-only}" in
  read-only) NONNET_TARGET_ARGS=("@@") ;;
  repair)    NONNET_TARGET_ARGS=(-f "@@") ;;
  router)    NONNET_TARGET_ARGS=(-a -f "@@"); export NTFS_KEEP_DIRTY=1 ;;
  *) echo "ntfs adapter: NONNET_TARGET_MODE must be read-only, repair, or router" >&2; return 2 ;;
esac

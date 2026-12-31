# Shared settings for persistent mode (sourced by the persist/ scripts).
#   pm_mode fork|gate|persist   sets the AFL/qemu environment for one execution mode:
#     fork    : stock fork mode from the ELF entry, libpm in the preload (it falls back to stdin), every input
#               runs httpd init + login again. Same as run_dispatch.sh, plus libpm.
#     gate    : fork server at the gate (AFL_ENTRYPOINT), no loop: init + login once, one fork per input.
#     persist : fork server + persistent loop at the gate, memory/fd/timer reset by pm_hook.so, input from shared
#               memory. The UNIFIRM persistent mode.
# Knobs: PM_CNT (iterations before qemuafl re-forks, default 10000), PM_GATE, INST (AFL_QEMU_INST_RANGES; empty =
# computed from a maps capture with this preload), GRAD=0 (no Layer-4 preload).
#
# Location-relative, not "/core/..." hard-coded: works both standalone (mounted at /core by dk.sh/idk.sh-style
# launchers, ROOTFS defaults to $ROOT/rootfs) and through run.sh's own "persist" stage (mounted at /work, with
# ROOTFS/TARGET/GUEST_LIBDL/GRAMMAR/SINKS/DICT/SEEDS/MUTATOR/HARNESS_PRELOAD/GRAD_SO already exported for THIS
# run's own unpacked firmware before calling here) -- exactly like server/run_dispatch.sh already works both ways.
# NOTE: named PM_HERE/PM_ROOT, not HERE/ROOT -- web_harness/env.sh (sourced below, same shell) defines its OWN HERE/ROOT,
# which would silently clobber ours since `source` shares one variable namespace with the caller.
PM_HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
PM_ROOT="$(cd "$PM_HERE/.." && pwd)"
. "$PM_ROOT/web_harness/env.sh"       # ROOTFS, TARGET, GUEST_LIBDL, AFL_PATH, AFL_QEMU_TRACE, HARNESS_PRELOAD, GRAD_SO,
                                 # GRAMMAR, SINKS, DICT, SEEDS, MUTATOR, TIMEOUT_MS, DURATION, say(), preflight()
                                 # all already respect pre-exported values, so this is a no-op when run.sh set them.
R="$ROOTFS"
PM_GATE="${PM_GATE:-0x2a000000}"
PM_BUILD="${PM_BUILD:-$PM_HERE/build}"        # run.sh: <run>/work/5_dispatch/pm_build (the code folder is read-only)
PM_LIB="$PM_BUILD/libpm.so"
PM_HOOK="$PM_BUILD/pm_hook.so"
export QEMU_LD_PREFIX="$R"
PRELOAD="$GUEST_LIBDL:$PM_LIB:$HARNESS_PRELOAD"
[ "${GRAD:-1}" = 1 ] && PRELOAD="$PRELOAD:$GRAD_SO"

pm_inst_ranges() {   # httpd + libCfm + libcommon + grad, as server/emit_inst_ranges.py does, for THIS preload
  m=$(mktemp)
  QEMU_SET_ENV="LD_PRELOAD=$PRELOAD" AFL_QEMU_DEBUG_MAPS=1 timeout -s KILL 60 "$AFL_QEMU_TRACE" "$TARGET" ${TARGET_ARGS:-} \
    </dev/null 2>&1 | grep -E '^[0-9a-f]+-[0-9a-f]+ ' > "$m" || true
  python3 -I "$PM_ROOT/web_harness/emit_inst_ranges.py" "$m" | sed -n 's/^AFL_QEMU_INST_RANGES=//p'
  rm -f "$m"
}

pm_mode() {
  unset AFL_ENTRYPOINT AFL_QEMU_PERSISTENT_ADDR AFL_QEMU_PERSISTENT_GPR AFL_QEMU_PERSISTENT_MEM \
        AFL_QEMU_PERSISTENT_EXITS AFL_QEMU_PERSISTENT_HOOK AFL_QEMU_PERSISTENT_CNT
  export QEMU_SET_ENV="LD_PRELOAD=$PRELOAD${PM_GUEST_ENV:+,$PM_GUEST_ENV}"
  [ -n "${INST:-}" ] || INST=$(pm_inst_ranges)
  export AFL_QEMU_INST_RANGES="$INST"
  case "$1" in
    fork) ;;
    gate) export AFL_ENTRYPOINT=$PM_GATE ;;
    persist)
      export AFL_ENTRYPOINT=$PM_GATE AFL_QEMU_PERSISTENT_ADDR=$PM_GATE AFL_QEMU_PERSISTENT_GPR=1 \
             AFL_QEMU_PERSISTENT_MEM=1 AFL_QEMU_PERSISTENT_EXITS=1 AFL_QEMU_PERSISTENT_HOOK=$PM_HOOK \
             AFL_QEMU_PERSISTENT_CNT="${PM_CNT:-10000}" ;;
    *) echo "pm_mode: fork|gate|persist" >&2; return 1 ;;
  esac
}

# MIPS32 local-input targets: fwtool and busybox tar (branch `mips-local-targets`)

Adds two adapters to the local-input registry (`harness/architecture/targets.py`), next to `jsonfilter`, for OpenWrt
MIPS32 LE/BE images. Nothing else in the MIPS scope changes: same arch stage, runners, Landlock jail, `run_local.sh`
campaign, `afl-showmap` queue replay and `finalize.py`. The web engine (DISPATCH) remains ARM32-only, and every
unsupported stage is still reported as such on MIPS.

| adapter | binary (first existing path) | campaign invocation | input | device invocation (not fuzzed as such) |
|---|---|---|---|---|
| `fwtool` | `usr/bin/fwtool`, `bin/`, `usr/sbin/`, `sbin/` | `fwtool -q -i /dev/null <file>` | file (`@@`) | `fwtool -q -i /tmp/sysupgrade.meta <image>` (`lib/upgrade/fwtool.sh`) on every image that is validated |
| `busybox_tar` | `bin/busybox`, `usr/bin/`, `sbin/`, `usr/sbin/` | `busybox tar -tz` | stdin | `tar -tzf /tmp/backup.tar.gz` (LuCI restore check), then `tar -C / -xzf` (`sysupgrade -r`; extraction not fuzzed) |

Both adapters use the same validated profiles as jsonfilter (`mips32{le,be}-r2-o32-mips16-soft-dynamic`). A binary on
any other profile is skipped with the reason; a missing binary is skipped silently. On ARM images both are listed as
skipped ("supports mips32le, mips32be"), and the ARM target list is unchanged (unit test).

## Mechanisms added (generic, opt-in per adapter)

- **`selfcheck_rc`** (`run_local.sh`): before the campaign, every `valid-*` and `malformed-*` seed runs once under
  plain QEMU in the Landlock jail. The campaign starts only if at least one `valid-*` seed exits with an accepted code
  **and** at least one `malformed-*` seed does not. This catches a binary that is present but does not parse the input:
  a BusyBox without the tar applet (rc 127) or without gzip (`-z` rejected), or a binary that ignores its input
  (tested: a non-tar binary at `bin/busybox` is refused with "all 7 malformed-* seeds were accepted too"). The log
  goes to `8_nonnet/<adapter>/selfcheck.txt`. jsonfilter has no `selfcheck_rc` and behaves as before.
- **`reach_pattern`** (`run_local.sh`): an ERE for the caller search of `reach.txt`. The default is still the binary
  name, which says nothing for a multi-call binary such as busybox. `busybox_tar` uses `(^|[^A-Za-z0-9_-])tar -|/bin/tar\b`
  and finds `sbin/sysupgrade`, `www/.../view/system/flash.js` and `usr/share/rpcd/acl.d/luci-mod-system.json`.
- **`finalize.py`, non-ARM only:** a crash PC is attributed to the target binary only if it lies in the target ELF's
  `PT_LOAD` ranges. Before, any PC below `0x40000000` counted as "in the binary". That is wrong under qemu-mips, where
  shared libraries are mapped at about `0x2b......` (the fwtool crash PC in musl `memcpy` was reported as
  `fwtool+0x2af35a14`). It is now reported as `0x2b335a14, outside fwtool (shared library or loader; not resolved)`. ARM
  keeps the old rule and text.

## Seeds and dictionaries

`harness/architecture/corpora/make_corpora.py` generates both corpora deterministically (a unit test checks that the
committed files equal its output). `valid-*` are accepted by the real binaries on LE and BE (exit 0), `malformed-*` are
rejected cleanly (exit 1, no crash); also checked by `RealFirmwareTests` when `SAPTANG_TEST_ROOTFS` is set. **No seed
is a crashing input** (unit test).

- fwtool (13): metadata image, metadata+signature image, alternative header byte order; malformed: no trailer, bad
  magic, bad CRC, size above the buffer limit, size past the start of the file, metadata version 1, signature only,
  truncated trailer, unknown type, metadata without payload (fwtool needs at least 1 byte before the block).
- busybox_tar (12): an OpenWrt-style config backup (ustar) at gzip level 9 and level 0, GNU long names, PAX headers,
  empty archive; malformed: bad tar header checksum, huge size field, truncated tar, truncated gzip, bad gzip CRC, bad
  deflate method, plain tar. **Level-0 (stored) seeds keep the tar headers verbatim inside the gzip stream**, so
  byte-level mutation reaches the tar header parser. busybox lists entries before it checks the gzip CRC at the end
  (the bad-CRC seed lists everything, then fails).
- Dictionaries: `fwtool.dict` (trailer magic, type and size values), `busybox_tar.dict` (gzip magic, ustar/GNU/PAX
  tokens, type flags, octal fields).

## fwtool trailer-size crash (triaged; regression test)

`harness/architecture/tests/data/fwtool-trailer-size.poc` (17 bytes) is the minimal input. The triage is in
`~/interiit/mips-fwtool-triage/FWTOOL_TRIAGE.md` (not in the repository). Summary:

- `extract_data()` computes `data_len = be32(tr.size) - 16` as `int` and rejects only `data_len > BUFLEN` (32768).
  The trailer itself is not CRC-covered, so a negative length passes and reaches `extract_tail()` → `memcpy(dest,
  cur + cur_len - len, (size_t)len)`. Confirmed in the stripped MIPS16 binary (signed `slt` compare at `0x400c0e`,
  `extract_tail` at `0x40115c`) and with gdb: the fault is in musl `memcpy`, length = `size - 16`.
- With `size = 0x0f` (len = -1) the copy writes about 3.6 KB past the 32 KiB heap buffer before the source runs off
  its mapping (observed under QEMU user mode: store at `0x2b3bc034`, past the buffer end `0x2b3bc030`).
  Root cause **CWE-839** (no minimum check); observed consequences **CWE-787** (out-of-bounds write) and CWE-125.
  The pipeline's finding says CWE-119, because `finalize.py` derives the CWE from the signal.
- Reproduces on all 5 OpenWrt 24.10.6 images (LE and BE), under plain QEMU and the AFL++ runners, inside Landlock.
- Reachability: the LuCI flash page (`/tmp/firmware.bin` → ubus `system.validate_firmware_image` →
  `/usr/libexec/validate_firmware_image` → `fwtool_check_image`) and `sysupgrade`. This needs an **authenticated**
  session with the flash permission, so it is not remotely exploitable without credentials and gives no privilege gain
  (that user may already flash firmware). Traced in the firmware files, not exercised on a booted device.
  Exploitability is not established.

## Known limitations

1. **busybox_tar forks its decompressor.** `tar -z` pipes the gzip data through a forked child (observed: `pipe()`,
   `fork()`, the child writes fd 4). AFL++ sees only the parent's exit status, so a crash in the inflate code would most
   likely appear as tar's error exit (1), not as a crash (inferred, not demonstrated). Inflate bugs need `busybox gunzip
   -c` as a target, which inflates in-process. Tar header parsing runs in the parent and is covered.
2. **Coverage is main-binary only for all MIPS adapters.** See "Shared-library instrumentation" below; this is a
   separate, not yet implemented pipeline change. fwtool and busybox_tar are not affected (their parsers are in the
   main ELF), jsonfilter is.
3. "pre-auth/non-network" in the run summary and "Authentication: not network-facing" in finding.txt are the
   pipeline's generic labels for local-input findings. The reach text of each adapter states the actual (authenticated)
   path.
4. Only OpenWrt 24.10.6 images (two builds: ath79 BE, mt7621 LE) were available. Other MIPS firmware may have neither
   binary, or builds on other profiles; both are skipped with the reason.
5. The fwtool crash dominates fwtool campaigns: it is found within about 120 executions from the
   `malformed-size-past-start` seed (only the size field changed). Further fwtool bugs, if any, are found next to it.

## Shared-library instrumentation (investigated, not implemented)

qemuafl (runner commit `ef1cd9a8`, `accel/tcg/cpu-exec.c`) always instruments the main ELF. `AFL_QEMU_INST_RANGES`
**adds** ranges and accepts module names (substring of the mapped path), which it resolves from the guest maps when
translation first reaches the main ELF's entry point, i.e. after the loader has mapped every `DT_NEEDED` library
(libraries loaded with `dlopen` later are not covered). `AFL_QEMU_EXCLUDE_RANGES` is checked first.
`AFL_INST_LIBS=1` instruments everything, including libc and the loader.

Seed-corpus edges (`afl-showmap -C`; LE, BE within 1 %):

| target | main (today) | main + parser lib | parser lib alone | AFL_INST_LIBS=1 |
|---|---|---|---|---|
| jsonfilter (`/libjson-c.so`) | 258 | 969 | 708 | 2190 |
| uci (`/libuci.so`, not an adapter) | 104 | 653 | 551 | 1811 |
| ucode `-c` (`/libucode.so`, not an adapter) | 143 | 2445 | 2313 | 4058 |
| fwtool | 152 | - | - | 1005 |
| busybox_tar | 983 | - | - | 2240 |

One 60 s jsonfilter campaign per mode (sequential, same seeds/dict; a single run each, not a statistical comparison):
execs/s within about 3 % (LE 956 / 940 / 967), stability 100 % / 99.1 % / 99.4 %, corpus 7 / 197 / 322, edges 289 /
1339 / 3243 (main / main+lib / all). Same picture on BE. Today's jsonfilter campaign keeps 7 queue entries because it
cannot see JSON parsing. The fwtool crash is still detected with `AFL_INST_LIBS=1`.

Recommended design (separate commit, then a separate validation): an optional `inst_libs` field per adapter (e.g.
`("/libjson-c.so",)`). `run_local.sh` then exports `AFL_QEMU_INST_RANGES` for `afl-fuzz` **and** the `afl-showmap`
queue replay, identically in `ours` and `baseline`, and records the resolved ranges (one `AFL_DEBUG=1` run) next to
`coverage.txt`. Use named libraries rather than `AFL_INST_LIBS` (libc/loader noise, map density). Edge counts then
change meaning, so they must not be compared with earlier runs. ARM is unaffected: the change is limited to
`run_local.sh` adapters; ARM's unmkpkg/ntfs use `run_nonnet.sh`, and the web engine sets its own ranges.

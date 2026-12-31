# Multi-architecture integration (`submission-multi-arch`)

This branch adds the multi-architecture work of the `multi-arch` branch to the `submission` pipeline. `run.sh`
stays the pipeline: it now identifies the firmware container, extracts it, decides the CPU architecture, and then
runs every stage that this architecture supports. Stages that it does not support are not run, and each is reported
as unsupported with its reason.

Status legend used below: **implemented** (code in this branch), **tested** (unit tests and/or a real run, listed in
section 8), **partially tested**, **untested**.

## 1. Starting points

| branch | commit | role |
|---|---|---|
| `submission` | `10e30098a8bb498380b26268eb9d67c29259bae1` (2026-12-06, "Submission layout: ...") | foundation; `submission-multi-arch` was created from it |
| `multi-arch` | `a9ad403edb985cb98caaa3efe98ed3bb0c57b015` (2026-12-06, "feat: integrate ARM firmware into multi-architecture pipeline") | source of `harness/architecture/` |

The two branches have **no common ancestor** (`git merge-base` returns nothing): `submission` is a squashed
re-layout and `multi-arch` builds on an older `core/` layout. A git merge was therefore not possible. Instead,
`harness/architecture/` was imported verbatim (commit `98da031`), and every later change is a separate commit against
that import. Neither original branch was modified, rebased or pushed.

## 2. Integrated pipeline

```
firmware.bin
  -> unpack   extraction/formats.py   container chain (uImage, TRX, newc CPIO, SquashFS, streams) -> firmware.json
              extraction/extract.py   container layers -> rootfs (CPU-independent); legacy SquashFS carve only as fallback
  -> arch     harness/architecture/detect_arch.py   ELF inventory -> family, endianness, ABI, ISA, float ABI, MIPS16,
              profile; QEMU user binary + AFL++ QEMU runner (manifest checked); unsupported stages; local-input targets
  -> [gate]   before every later stage: run it, or report "<stage>: UNSUPPORTED on <family>: <reason>"
  -> arm32le: detect -> bootcheck -> static -> interfaces -> mutator -> sequences [-> llm] -> gradient -> dispatch
              -> coverage -> triage -> rootcause                                  (unchanged DISPATCH pipeline)
  -> all:     nonnet (targets.py registry: unmkpkg/ntfs on ARM via run_nonnet.sh; jsonfilter, fwtool, busybox_tar on MIPS via run_local.sh)
  -> summary -> result (findings/, findings.csv, metrics/ incl. arch.json + unsupported_stages.csv, REPORT.md)
```

The pipeline keeps the following concerns in separate modules:

| concern | module |
|---|---|
| firmware-format identification | `extraction/formats.py` (never selects a CPU; the uImage CPU field is reported as a hint only) |
| firmware extraction | `extraction/extract.py` |
| ELF and architecture identification | `harness/architecture/elf.py`, `architecture.py` (multi-arch, unchanged) |
| endianness and ABI detection | `architecture.py`, `resolve.py` + `profiles.json` (unchanged), summarised by `detect_arch.py` |
| runtime/emulator selection | `detect_arch.py` (family -> QEMU user binary, runner dir, manifest check), `runtime.py`/`fuzz.py` (sysroot + runner validation per campaign) |
| target and harness preparation | `harness/architecture/targets.py` (registry), `engine/non_network/run_local.sh`; ARM web: unchanged `harness/web_harness/` |
| which stages run on which family | `harness/architecture/stages.py` |

## 3. Reused from `submission` (unchanged in behaviour on ARM)

All stages of the network scope (detect, bootcheck, static, interfaces, mutator, sequences, llm, gradient, baseline,
dispatch, multinode, coverage, triage, rootcause, patchdiff) and their code are unchanged. The same holds for the
non-network ARM adapters (`run_nonnet.sh` for unmkpkg and ntfs, its jail and mutators), the result layout,
`findings.csv` columns, `engine.csv` columns, the dashboard, the offline image and the non-root execution.

On an arm32le image, the behaviour changes in only these places:
- `unpack` now uses the new extractor. On AC15 it produces the identical rootfs (section 8.2), and the legacy carve
  remains as a logged fallback.
- `nn_targets` comes from the registry. It gives the same output as before, which a unit test checks against the
  old shell function.
- Reporting gains additive lines and files: the architecture and format lines in `run_info.txt`, `metrics/arch.json`,
  `metrics/firmware_format.json`, and the architecture rows in `REPORT.md`.

## 4. Integrated from `multi-arch`

| component | where now | changes |
|---|---|---|
| `elf.py`, `architecture.py`, `resolve.py`, `runtime.py`, `profiles.json`, `fuzz.py` | `harness/architecture/` | none |
| uImage/TRX/newc/SquashFS/nested-stream extraction (`firmware.py` `CpioEntry` .. `_identify_extract`) | `extraction/extract.py` (+ `formats.py` for the header parsers) | accepts top-level TRX images (multi-arch only followed TRX inside a uImage payload); command line |
| ELF inventory (`firmware.py` `_inventory`) | `harness/architecture/detect_arch.py` | none |
| adapter registry (`TARGET_ADAPTERS`, `_discover_targets`) | `harness/architecture/targets.py` | jsonfilter kept; unmkpkg/ntfs added (ARM); the ARM httpd "E1" adapter dropped (see below) |
| `build-afl-qemu.sh` | `harness/architecture/` | builds per family into any new directory (was: fixed `/tmp` paths of one machine); also builds `afl-tmin` |
| jsonfilter corpus | `harness/architecture/corpora/jsonfilter/` | + token dictionary `jsonfilter.dict` |
| unit tests `test_multiarch.py`, `test_firmware.py` | `harness/architecture/tests/` | `test_firmware.py` retargeted to `extract.py`; 3 tests of the dropped ARM httpd backend removed with it; the registry test ported to `targets.discover` |

**Not integrated from `multi-arch`, by design:**
- The root `run.sh` launcher and `firmware.py`'s `run_firmware` orchestration, a second, independent pipeline. The
  `submission` `run.sh` stays the only orchestrator.
- The ARM httpd backend of `firmware.py`: a pinned single-handler (`fromAdvSetLanip`) persistent campaign. It read
  `core/baseline-and-efficiency/`, which does not exist on `submission`, and it duplicated the ARM web path, which
  the `submission` pipeline already covers fully (DISPATCH).

## 5. New components

| file | purpose | status |
|---|---|---|
| `extraction/formats.py` | container identification, `0_unpack/firmware.json` | implemented, tested |
| `harness/architecture/detect_arch.py` | `arch` stage | implemented, tested |
| `harness/architecture/stages.py` | stage-support table with reasons | implemented, tested |
| `harness/architecture/targets.py` | adapter registry, discovery, adapter spec | implemented, tested |
| `engine/non_network/run_local.sh` | campaign for registry adapters on any supported family: launch check, Landlock jail, AFL++ QEMU, crash replay, `afl-showmap` queue coverage, reachability evidence | implemented, tested on MIPS32 LE/BE |
| `run.sh` | `arch` stage, stage gate, registry `nn_targets`, unpack via formats/extract, report fields | implemented, tested |
| `triage/reporting/finalize.py` | non-network findings on the family's QEMU, stdin adapters, ELF base/symbols for non-ARM, registry texts | implemented, tested |
| `triage/reporting/run_report.py` | architecture, container chain and unsupported stages in `REPORT.md` | implemented, tested |
| `Dockerfile`, `install_native.sh` | `binwalk`, MIPS32 runners `/afl-mipsel`, `/afl-mips` | implemented, **untested** (no Docker daemon or root on the integration machine; the same build script was run natively, section 8.1) |
| tests `test_pipeline_integration.py` (25), `test_finalize_mips.py` (2) | unit and pipeline tests | 98/98 passing (section 8.6) |

## 6. Architecture and firmware-format support matrix

| family | endianness | ABI / tuple | recognised | runs in this pipeline | evidence |
|---|---|---|---|---|---|
| ARM32 | little | EABI5, uClibc (AC15-class) | yes | full pipeline | AC15 regression, section 8.3 |
| MIPS32 | little | R2, o32, soft-float, MIPS16 ASE, musl dynamic (OpenWrt) | yes | local-input scope (jsonfilter, fwtool, busybox_tar) | 4 OpenWrt mt7621 images, section 8.4; docs/MIPS_LOCAL_TARGETS.md |
| MIPS32 | big | R2, o32, soft-float, MIPS16 ASE, musl dynamic (OpenWrt) | yes | local-input scope (jsonfilter, fwtool, busybox_tar) | OpenWrt ath79 carambola2, section 8.4; docs/MIPS_LOCAL_TARGETS.md |
| MIPS32 LE/BE | either | static R1/R2 o32 profiles of multi-arch | yes | profile-level only (multi-arch evidence); no adapter in the registry uses them | multi-arch tests |
| MIPS32 LE/BE | either | other dynamic tuples, FP64, R6, PIE | recognised, not executable | no | `resolve.py` (unchanged) |
| MIPS64, AArch64, x86, ARM big-endian, other | - | - | identified by `elf.py` | **no**: `arch` stage exits 3 with the reason | unit test |

**MIPS16:** the profiles cover MIPS32R2 binaries that carry the MIPS16 ASE (e_flags `0x04000000`, ABI-flags ASE
`0x400`). These are ordinary MIPS32 executables with MIPS16 code, which the pinned QEMU runner executes. The arch
stage reports `MIPS16 yes/no`. A pure MIPS16-only target type does not exist as a separate profile, and none was
tested.

| firmware container | identified | extracted | evidence |
|---|---|---|---|
| U-Boot legacy uImage (header and payload CRC; none/gzip/bzip2/lzma payload) | yes | yes | AC15, 5 OpenWrt images, unit tests |
| Broadcom TRX inside a uImage payload | yes | yes | AC15 (uImage -> TRX -> SquashFS) |
| Broadcom TRX at the top level | yes | yes | AC15's real TRX carved out as a top-level file, plus a unit test |
| newc CPIO (070701/070702), also inside LZMA streams | yes | yes | 3 OpenWrt initramfs images, unit tests |
| SquashFS (LE superblock) after a container or raw | yes | yes | AC15, 2 OpenWrt sysupgrade images |
| nested gzip/bzip2/xz/LZMA streams (up to 4 layers) | yes | yes | OpenWrt initramfs (LZMA, 1 and 2 nested layers) |
| other (JFFS2, UBI, encrypted vendor images, ...) | reported `unknown`/`raw` | no; then the legacy SquashFS carve; failing that, `run.sh` has no rootfs | - |

## 7. Stage compatibility matrix

| stage | arm32le | mips32le / mips32be | if not run: reason recorded |
|---|---|---|---|
| unpack | runs | runs | - |
| arch | runs | runs | - |
| detect | runs (as before) | **report only** (shows which web server the image has; no target is used) | web engine ARM32-only |
| bootcheck, sequences, llm | runs | **unsupported** | ARM uClibc harness preloads under qemu-arm |
| static, interfaces, mutator | runs | **unsupported** | capstone ARM mode / ARM handler tables / grammar from them |
| gradient | runs | **unsupported** | `libdispatch_grad.uclibc.so` is an ARM build |
| dispatch, multinode, baseline (web) | runs | **unsupported** | ARM harness, gradient shim and ARM `/afl` runner |
| coverage (web real-coverage) | runs | **unsupported** | replays the web campaign with the ARM runner and preloads |
| triage (web) | runs | **unsupported** | qemu-arm-static + ARM `segloc.so` |
| rootcause | runs | **unsupported** | guest modules built with arm-linux-gnueabi-gcc |
| patchdiff | runs | **unsupported** | replays web findings with qemu-arm-static |
| nonnet / nonnet_wait | unmkpkg, ntfs | jsonfilter, fwtool, busybox_tar (each if present on a validated profile; fwtool/busybox_tar also pass a seed self-check) | ARM adapters on a MIPS image: skipped with reason |
| local-input campaign: crash replay | `finalize.py` (qemu-arm) | `run_local.sh` + `finalize.py` (qemu-mips/mipsel) | - |
| local-input coverage | AFL++ edges | AFL++ edges + `afl-showmap` queue replay | - |
| local-input CWE / CVSS | CWE by signal; no CVSS (as on submission) | same | - |
| local-input reachability | fixed text (as on submission) | text + files of the image that call the target | - |
| summary, result | runs | runs | - |

Each unsupported stage prints `==== <stage>: UNSUPPORTED on <family> ====` and its reason, and appears in
`metrics/unsupported_stages.csv`. `REPORT.md` lists these stages as "stages NOT run on this architecture (not run,
not passed)". The `stages requested` row of `run_info.txt`/`REPORT.md` still lists what the tags asked for.

## 8. Tests and results

All runs used the real `run.sh` on the integration machine (AMD Ryzen 7 7435HS, 4 logical CPUs, 5.8 GB RAM, WSL2
Ubuntu 24.04). They ran natively in a rootless user+mount namespace with the code at `/work`, as in the image. ARM
used `/afl` = AFL++ 4.21c (the machine's build). MIPS used the 4.32c runners built by `build-afl-qemu.sh`
(section 8.1). Outputs are kept outside git, under `~/interiit/runners/e2e-out/`.

### 8.1 Runner builds

`harness/architecture/build-afl-qemu.sh mips32le|mips32be <dir>` was run from an AFL++ v4.32c checkout
(`c340a022...`, QemuAFL `ef1cd9a8cb`). Both builds ran natively and succeeded in about 8 and 6 minutes, and each wrote a
schema-3 manifest. The arch stage reports `runner ... ok` for both.

### 8.2 Firmware formats (independent of the CPU)

| input | identified (`formats.py`) | extracted (`extract.py`) | arch from the extracted ELFs |
|---|---|---|---|
| AC15 `US_AC15V1.0BR_V15.03.05.18` | uImage -> TRX (CPU field "arm", hint only) | uImage -> TRX -> SquashFS; **identical** to the legacy carve: content diff empty; type/mode/size/link target of all 923 entries identical | arm32le |
| AC15's TRX carved out as a top-level file (real vendor TRX) | TRX | TRX -> SquashFS; identical to the legacy AC15 rootfs; the unchanged `detect_target.py` finds `/bin/httpd`, goahead, socket | arm32le |
| OpenWrt 24.10.6 ramips adslr_g7 sysupgrade | uImage -> lzma payload | uImage trailing data -> SquashFS | mips32le |
| OpenWrt adslr_g7 initramfs-kernel | uImage -> lzma payload | uImage -> nested LZMA -> newc CPIO | mips32le |
| OpenWrt afoundry_ew1200 sysupgrade | uImage -> none payload | uImage trailing data -> SquashFS | mips32le |
| OpenWrt afoundry_ew1200 initramfs-kernel | uImage -> none payload | uImage -> nested LZMA -> nested LZMA -> newc CPIO | mips32le |
| OpenWrt ath79 carambola2 initramfs-kernel | uImage -> lzma payload | uImage -> newc CPIO | mips32be |
| GNU `cpio -H newc` archive of the OpenWrt LE rootfs (16.6 MB) | newc CPIO (validated) | newc CPIO, identical to the source tree, under a 2 GB memory limit | mips32le |
| the same archive gzip-compressed | gzip stream (not validated as a container) | nested gzip -> newc CPIO, identical | mips32le |

In every case the CPU was decided from `bin/busybox` of the extracted rootfs, never from the container. Variants
**not** tested include: TRX v2 / multi-partition TRX with a separate rootfs partition, uImage multi-file images, the
070707 "odc" and binary CPIO formats (not supported), big-endian SquashFS, JFFS2/UBI, and encrypted vendor images.

Two defects were found by this validation and fixed in commit `3b767cb`:
- `extract.py` tried every CPIO member header as a new archive and kept each parse in memory, so time and memory
  grew quadratically. The 16.6 MB archive above exhausted the machine.
- `formats.py` called any blob starting with `070701` a validated CPIO.

### 8.3 ARM regression (AC15)

The same command ran on the integration branch and on pristine `submission` `10e3009` (separate detached worktree,
unmodified), one after the other:
`run.sh US_AC15V1.0BR_V15.03.05.18_multi_TD01.bin 300` with `CORES=4 TRUMAN_SECS=180 COV_SECS=300 FINALIZE_SECS=60 NONNET_SECS=300`.
The integration run was interrupted by a WSL hang after its `triage` stage (cause: the CPIO defect above, in a
separate test). It was resumed with the stage tags `rootcause summary result` on the same run folder.

| check | pristine submission | integration branch | verdict |
|---|---|---|---|
| exit status | 0 | 0 | same |
| extraction | legacy carve, 923 entries | uImage -> TRX -> SquashFS, 923 entries | identical content hash |
| arch stage | - | arm32le, EABI5, `unsupported_stages=none` | gate changes nothing on ARM |
| target.env (TARGET, MODULES, PROFILE, SERVER_KIND, GUEST_LIBDL, CODE_LO/HI) | /bin/httpd, goahead, 3 modules | same | byte-identical |
| static analysis (grammar, sinks, interface-recovery grammar) | | | identical hashes |
| mutator seeds | 367 | 367 | identical |
| dispatch command line (both instances) | | | identical |
| dispatch campaign | 59,927 execs, 17,839 edges, 39 crashes, stability 100% | 41,408 execs, 17,962 edges, 62 crashes, stability 100% | stochastic; exec rate differs with machine load and CPU affinity, not code |
| real coverage | httpd 32.33%, handlers 171/181 | httpd 32.53%, handlers 171/181 | equivalent |
| triage | 33 groups, 33 reproducible | 48 groups, 48 reproducible | same behaviour |
| root-cause triage | 39 inputs, 22 root causes | 62 inputs, 27 root causes | same behaviour |
| unmkpkg | 244 edges | 244 edges | same |
| ntfs | failed: fork-server handshake (`/afl4m` hard-coded, absent on this machine) | 8,522 edges, 1 crash reproduced | environment (image has `/afl4m`); `AFL4M_DIR` override added |
| findings | 30 (CWE-121/125/476/78) | 38 (same classes + 1 CWE-787 + 1 ntfs) | stochastic |
| result layout | findings/, findings.csv, metrics/, rootcause/, REPORT.md, README.txt | same + metrics/arch.json, firmware_format.json | compatible (additive) |

The "reproduced = no" rows (6 pristine, 7 integration) are pre-existing behaviour of `finalize.py`, unchanged.
**Verdict: no ARM regression found.**

### 8.4 MIPS32 end-to-end (5 OpenWrt images, 120 s campaigns)

Command: `run.sh <image> 120` (`CORES=4 FINALIZE_SECS=60`), 3 + 3 runs in parallel, plus one failure case.

| run | family / profile | rootfs from | campaign (jsonfilter) | queue replay | run exit |
|---|---|---|---|---|---|
| adslr_g7 sysupgrade | mips32le, R2 o32 soft, MIPS16 | uImage trailing SquashFS | ours: 91,438 execs, 294 edges, 0 crashes | 294 edges | 0 |
| adslr_g7 initramfs | mips32le | uImage -> LZMA -> CPIO | ours: 92,083 execs, 295 edges | 295 | 0 |
| ew1200 sysupgrade | mips32le | uImage trailing SquashFS | ours: 94,555 execs, 294 edges | 294 | 0 |
| ew1200 initramfs | mips32le | uImage -> LZMA -> LZMA -> CPIO | ours: 93,210 execs, 294 edges | 294 | 0 |
| carambola2 initramfs | **mips32be**, R2 o32 soft, MIPS16 | uImage -> CPIO | ours: 92,062 execs, 294 edges | 294 | 0 |
| adslr_g7 sysupgrade, tag `baseline` | mips32le | | stock havoc: 92,713 execs, 294 edges | 294 | 0 |
| carambola2, runner set to a missing dir | mips32be | | `FAILED: AFL++ QEMU runner for mips32be: missing` | - | **5** (`RUN FAILED`; was 0 before commit `66e3aa7`) |

Every run used Landlock ABI 7 and the matching QEMU (`qemu-mipsel-static` or `qemu-mips-static`). Each run listed
**13 files in the image that call jsonfilter** (`/lib/functions/network.sh`, `/etc/init.d/dnsmasq`, ...) as
reachability evidence. Coverage saturates at about 294 edges within 2 minutes, both "ours" and baseline.
**This is pipeline-execution evidence, not an effectiveness comparison.** No crash was found in jsonfilter. The MIPS
crash -> finding -> `repro.sh` path is covered by `tests/test_finalize_mips.py` (LE and BE, synthetic target),
not by a real jsonfilter crash.

Stage-by-stage status, identical for the 4 LE images and the BE image:

| # | stage | status | note |
|---|---|---|---|
| 1 | firmware format identification | PASS | |
| 2 | extraction | PASS | SquashFS and CPIO variants above |
| 3 | architecture detection | PASS | from bin/busybox; 66 (BE) / 77 (LE) executable ELFs, all mips32 |
| 4 | endianness / ABI | PASS | LE vs BE, o32, mips32r2, soft-float, MIPS16 yes |
| 5 | rootfs discovery | PASS | |
| 6 | binary inventory | PASS | every executable ELF resolved against profiles.json (arch.json) |
| 7 | target selection | PARTIAL | local-input adapters only (jsonfilter); the web server (`uhttpd`) is not a target |
| 8 | runtime / QEMU selection | PASS | family QEMU + MIPS runner, manifest and SHA256 checked, sysroot validated by fuzz.py |
| 9 | harness preparation | PARTIAL | stdin adapter only; the DISPATCH web harness is ARM-only |
| 10 | static analysis / interface discovery | NOT SUPPORTED | capstone ARM mode, ARM handler tables |
| 11 | DISPATCH fuzzing | NOT SUPPORTED | ARM guest shims and ARM runner; the jsonfilter campaign is plain AFL++ QEMU (+ dictionary), not DISPATCH |
| 12 | coverage | PARTIAL | AFL++ edges + afl-showmap queue replay; the web real-coverage stage (cov.so, % of server code) is ARM-only |
| 13 | crash validation / replay | PARTIAL | implemented and tested on a synthetic MIPS target (LE/BE); no real MIPS crash in these runs |
| 14 | triage / root cause | NOT SUPPORTED | web triage and rctriage are ARM-only; local findings are grouped by (signal, last PC) as for unmkpkg/ntfs |
| 15 | CWE / CVSS | PARTIAL | CWE from the signal (as for ARM non-network findings); no CVSS/CSAF |
| 16 | reachability | PARTIAL | callers listed from the image; attacker reachability not proven |
| 17 | final result generation | PASS | findings.csv, metrics (engine.csv, arch.json, unsupported_stages.csv), REPORT.md with the unsupported stages |

**A full DISPATCH pipeline run on MIPS was not achieved.** Stages 10, 11 and 14 do not exist for MIPS.

### 8.5 MIPS16

- **Identification:** e_flags ASE bit `0x04000000` and ABI-flags ASE `0x400` (`architecture.py`, `detect_arch.mips16_of`).
  readelf shows `mips16` in the flags of jsonfilter, busybox, libjson-c and libubox in all five images.
- **Execution:** tracing jsonfilter with `qemu-mipsel-static -d in_asm` shows QEMU decoding 16-bit MIPS16 instructions
  in jsonfilter's own text (`0x400edc`), with QEMU's "Disassembler disagrees with translator" note, and 142 / 144
  two-byte instruction steps (LE / BE). The output is correct (`[ 1, 2, { "y": "z" } ]`). The exported
  functions of the libraries are not MIPS16 (0 of 2,129 `[MIPS16]` dynamic symbols); the MIPS16 code is internal.
- **Instrumentation:** AFL++ QEMU instruments translation blocks independently of the ISA mode. The jsonfilter
  campaigns collect 294 stable edges (stability 100%, identical afl-showmap replay) on code that includes MIPS16
  blocks.
- **Not validated:** a crash inside MIPS16 code (PC, symbol, minimisation), MIPS16-only binaries, other MIPS16 programs.

**Classification: implemented but partially validated.** MIPS16 code executes and is covered in one real adapter
(jsonfilter) on LE and BE. Triage of MIPS16 crashes is untested.

### 8.6 Test suite

`PYTHONDONTWRITEBYTECODE=1 python3 -m unittest discover -s harness/architecture/tests -p 'test_*.py'`: **98 tests, all
pass**. The suite has these parts:
- 71 from multi-arch: 60 in `test_multiarch.py` (unchanged) and 11 extraction tests in `test_firmware.py`
  (retargeted to `extract.py`). Of the 75 imported tests, 3 were removed together with the dropped ARM httpd backend,
  and 1 was ported to `test_pipeline_integration.py`.
- 25 in `test_pipeline_integration.py`, of which 5 are regression tests from this validation.
- 2 in `test_finalize_mips.py`.

The critical architecture behaviour is tested on real bytes, not mocks: ELF identities built by `make_elf`, real
MIPS binaries compiled with `mipsel-linux-gnu-gcc -EL/-EB` and executed by QEMU, and the old shell `nn_targets`
executed against the registry. Mocks are used only for `resolve_target` in the registry test (as in multi-arch) and
to count parses in the CPIO regression test.

## 9. Known limitations

1. **DISPATCH (the web engine, layers 1-4) does not run on MIPS.** It needs MIPS builds of the guest-side harness
   (`libharness.so`, `persistent_hook.so`, `segloc.so`, the gradient shim, the root-cause modules) and a MIPS decoder
   in the static analysis. Neither exists, and no musl MIPS cross toolchain is in the image. On MIPS images, the
   pipeline fuzzes local-input adapters only. It does not fuzz the web server (OpenWrt's `uhttpd`).
2. **MIPS adapters.** `jsonfilter`, and since branch `mips-local-targets` also `fwtool` and `busybox_tar`
   (docs/MIPS_LOCAL_TARGETS.md, including the triaged fwtool trailer-size crash). Originally only `jsonfilter` was in the registry for MIPS. It reads JSON on stdin with a fixed expression,
   and its "ours" mode is AFL++ havoc with a token dictionary. There is no structure-aware mutator, and the mode is
   not DISPATCH. Its reachability from an attacker is not proven: the image's scripts call it, but whether
   attacker-controlled JSON reaches it depends on those callers.
3. **Non-network findings carry a CWE derived from the signal and no CVSS/CSAF**, exactly as `submission` does for
   unmkpkg/ntfs.
4. **The Docker image changes are untested.** The integration machine had no running Docker daemon and no root. The
   pipeline was run natively in a rootless user+mount namespace with the code at `/work` (as in the image). The ARM
   runner there is AFL++ 4.21c (the machine's `/afl`); the image pins 4.32c. The MIPS runners are 4.32c, built with
   this branch's script.
5. **No MIPS baseline comparison is claimed.** The MIPS campaigns validate pipeline execution only. The "ours vs
   baseline" numbers in section 8.4 are single short runs on one machine, which is not a statistical comparison.
6. **Format variants:** one real TRX (Broadcom, from AC15), uImage with none/lzma payloads, newc CPIO (OpenWrt and GNU cpio),
   LE SquashFS. Other variants are listed as untested in section 8.2.
7. **MIPS16:** implemented and partially validated (section 8.5). Crash triage inside MIPS16 code is untested.
8. `detect` on MIPS is report-only and uses the unchanged ARM-oriented detector, whose reason text (e.g. "no web
   server binary that listens on a socket" for OpenWrt `uhttpd`, which uses libubox sockets) is informational.

## 10. Unsupported combinations (fail clearly)

| combination | behaviour |
|---|---|
| CPU other than ARM32-LE / MIPS32-LE/BE | `arch` stage: `UNSUPPORTED FIRMWARE: CPU family <x> has no execution profile`, exit 3 |
| MIPS image without a registry adapter on a validated, execution-supported profile | `arch` stage exit 3: web engine ARM-only and no local-input adapter matched (reasons listed) |
| MIPS runner missing or manifest/SHA256 mismatch | `arch` prints a WARNING. The campaign fails with `nonnet: <adapter> ... FAILED: AFL++ QEMU runner ...`. If no campaign ran, `run.sh` ends with `RUN FAILED` and exit 5 after writing summary and result (tested). |
| profile/sysroot validation rejected by `fuzz.py` | `nonnet: ... FAILED: launch rejected by harness/architecture/fuzz.py: <reason>` |
| ARM-only adapter binary (unmkpkg/chkntfs) in a MIPS image | not used; `arch: local-input candidate ... not used: adapter ... supports arm32le` |
| no extractable rootfs | `extract.py` exit 3 with the reason, then the legacy SquashFS carve, logged |
| web stages on MIPS (incl. tags `baseline`, `persist`, `multinode`, `patchdiff`) | not run; `UNSUPPORTED on <family>` with reason |

## 11. Remaining work before this branch is submission-ready

1. Build the Docker image from this branch (`docker build -t fuzzbox:final .`, about 25 extra minutes for the two
   MIPS runners). Then re-run section 8 inside the image, as an evaluator would.
2. Decide whether MIPS support with local-input adapters only is enough for the presentation. The web engine on MIPS
   (item 9.1) is the real gap. Closing it means cross-building the guest shims for MIPS musl and adding a MIPS mode
   to the static analysis.
3. Add more MIPS adapters, or a structure-aware JSON mutator for jsonfilter, if MIPS fuzzing effectiveness (not only
   execution) is to be claimed. Then run a fair baseline: same target, budget, cores and runner, repeated.
4. Update the top-level README tables (stage list, versions, limits) when the image build is confirmed. The README
   was updated for the new stage and the MIPS scope only.
5. Merge or retire `multi-arch` and set the repository's default branch deliberately. This was not done here, by
   instruction.

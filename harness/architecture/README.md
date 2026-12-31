# harness/architecture: CPU architecture, runtime and stage support for run.sh

This package is the `arch` stage of `run.sh` and the launcher of the local-input campaigns on non-ARM images.
It came from the `multi-arch` branch (commit a9ad403); its ELF/ABI/profile code is unchanged, the standalone
firmware launcher of that branch is replaced by the pipeline stages below. Full integration notes, test results and
limitations: `docs/MULTI_ARCH_INTEGRATION.md`.

| file | role in the pipeline |
|---|---|
| `elf.py` | strict ELF parser (class, byte order, program/section/dynamic tables, interpreter, DT_NEEDED) (multi-arch, unchanged) |
| `architecture.py` | ARM EABI/float and MIPS ISA/ABI/FP-ABI/ASE interpretation (multi-arch, unchanged) |
| `profiles.json`, `resolve.py` | ELF tuple -> execution profile; `execution-supported` only with a validated runtime (unchanged) |
| `runtime.py` | firmware sysroot validation: interpreter, every DT_NEEDED library, ABI, byte order, no escaping links (unchanged) |
| `fuzz.py` | AFL++ QEMU launch with runner-manifest check (family, CPU target, pinned commits, SHA256) (unchanged) |
| `detect_arch.py` | **arch stage**: ELF inventory -> family (arm32le / mips32le / mips32be), ABI, MIPS16, QEMU user binary, runner, unsupported stages, local-input targets -> `0_unpack/arch.env`, `arch.json` |
| `stages.py` | which run.sh stages each family can run, and why the others cannot |
| `targets.py` | local-input adapter registry (unmkpkg, ntfs: ARM; jsonfilter: OpenWrt MIPS16 LE/BE) |
| `build-afl-qemu.sh` | builds a MIPS32 AFL++ v4.32c QEMU runner per family with its manifest (`/afl-mipsel`, `/afl-mips` in the image) |
| `corpora/` | jsonfilter seeds (multi-arch) and token dictionary |
| `tests/` | `python3 -m unittest discover -s harness/architecture/tests -p 'test_*.py'` |

Firmware containers are identified and extracted independently of the CPU, in `extraction/formats.py` and
`extraction/extract.py` (uImage, TRX, newc CPIO, SquashFS, nested gzip/bzip2/xz/LZMA).

## What runs on which architecture

| family | network scope (web server: DISPATCH layers 1-4, triage, root cause, coverage, patch-diff) | local-input scope |
|---|---|---|
| arm32le | yes: the original pipeline, unchanged | unmkpkg, ntfs (structure-aware mutators, jail) |
| mips32le, mips32be | **not run**, reported `UNSUPPORTED` per stage with the reason (ARM-only guest shims, capstone ARM, qemu-arm, ARM `/afl`) | registry adapters on validated profiles (jsonfilter): AFL++ QEMU campaign, crash replay, queue coverage, findings with CWE and repro.sh |
| other CPUs | not run | not run; the arch stage stops the run (exit 3) |

## Runner builds

    harness/architecture/build-afl-qemu.sh mips32le /afl-mipsel     # CPU_TARGET=mipsel
    harness/architecture/build-afl-qemu.sh mips32be /afl-mips       # CPU_TARGET=mips

`SAPTANG_AFL_SOURCE=<AFL++ v4.32c checkout>` copies a local checkout instead of cloning. The pipeline uses
`/afl-mipsel` and `/afl-mips` unless `SAPTANG_AFL_PATH_MIPS32LE` / `SAPTANG_AFL_PATH_MIPS32BE` point elsewhere.

## Profile capability matrix and validation evidence (from multi-arch a9ad403)

The sections below are the multi-arch branch's record of which ELF tuples it validated and how; they describe the
profiles and the runner, not this pipeline's stage coverage.

### ELF and MIPS metadata

elf.py validates the generic ELF header, class, byte order, versions, table bounds, program and section headers, load segments, interpreter strings, and dynamic metadata using the file's declared endianness. architecture.py interprets ARM ABI flags and MIPS ISA/ABI/FP metadata separately.

MIPS e_flags and ABI-flags data must agree. 0x50000000 is MIPS32 Release 1, 0x70000000 is MIPS32R2, and 0x90000000 is MIPS32R6. The parser can identify additional MIPS variants and FP ABI values; profiles below are narrower than recognition.

### Capability matrix

| Architecture | Endianness | ELF type | ISA | ABI | FP ABI | Linking | Recognition | Execution validation | Evidence |
|---|---|---|---|---|---|---|---|---|---|
| ARM32 | Little | ET_EXEC / ET_DYN | EABI5 profile | ARM EABI5 | Existing profile flags | Dynamic uClibc | Yes | Yes, existing HTTPD regression | Existing loader/libc sysroot and persistent-mode integration |
| MIPS32LE | Little | ET_EXEC | Release 1 | o32 | Soft, FP32 (double ABI tag) | Static | Yes | Yes | Direct QEMU and AFL++ showmap for both tuples |
| MIPS32LE | Little | ET_EXEC | Release 2 | o32 | Soft, FP32 (double ABI tag), FPXX, single | Static | Yes | Yes | Direct QEMU and AFL++ showmap per tuple; campaign/crash replay on the base smoke target |
| MIPS32LE | Little | ET_EXEC | Release 2 | o32 | FP64 | Yes | No | No | System QEMU executes the test; pinned AFL++ QEMU default CPU 24Kf raises SIGILL |
| MIPS32LE | Little | ET_EXEC / ET_DYN PIE | Release 2 | o32 | FPXX | Dynamic | Yes | Yes with the validated /usr/mipsel-linux-gnu sysroot | Direct QEMU, AFL++ showmap and bounded campaigns for ET_EXEC and PIE |
| MIPS32LE | Little | ET_EXEC | Release 2 + MIPS16 ASE | o32 | Soft | Dynamic musl (/lib/ld-musl-mipsel-sf.so.1) | Yes | Yes with the extracted OpenWrt runtime | Four OpenWrt jsonfilter AFL++ QEMU campaigns; 289-294 edges per image |
| MIPS32BE | Big | ET_EXEC | Release 1 | o32 | Soft, FP32 (double ABI tag) | Static | Yes | Yes | Direct QEMU and AFL++ showmap for both tuples |
| MIPS32BE | Big | ET_EXEC | Release 2 | o32 | Soft, FPXX, single | Static | Yes | Yes | Direct QEMU and AFL++ feedback per tuple; bounded campaign and SIGABRT replay |
| MIPS32BE | Big | ET_EXEC | Release 2 | o32 | FP64 | Yes | No | No | System QEMU executes the test; pinned AFL++ QEMU raises SIGILL |
| MIPS32BE | Big | ET_EXEC | Release 2 + MIPS16 ASE | o32 | Soft-float | Dynamic musl (/lib/ld-musl-mips-sf.so.1) | Yes | Yes with the extracted OpenWrt runtime | Existing pinned MIPS32BE runner; direct QEMU, repeatable AFL++ showmap, and bounded jsonfilter campaign |
| MIPS32BE | Big | Other dynamic ET_EXEC / ET_DYN tuples | Release 1/2 | o32 | Identifiable values | Dynamic | Yes | No | No matching validated loader, ABI tuple, and runner capability |
| MIPS32LE/BE | Either | Other types/tuples, including MIPS32R6 and MIPS64 identification | As metadata allows | As metadata allows | As metadata allows | Any | Limited recognition | No | No execution profile; MIPS64 execution is out of scope |

FP32 here means the o32 hard-float ABI using 32-bit FPRs (the ELF ABI-flags class is double); FPXX remains a separate ABI class. FP64 is deliberately not executable through this runner until its SIGILL is resolved. Static PIE/ET_DYN is not supported. A missing PT_INTERP does not by itself make an ELF static.

The static smoke binaries validate framework and runner behavior. The MIPS16 dynamic profiles were verified on real OpenWrt 24.10.6 jsonfilter executables. The LE profile accepts the recorded MIPS32LE R2/o32/soft-float tuple with e_flags ASE bits 0x04000000, ABI-flags ISA extension 0, and ABI-flags ASE bits 0x00000400. The BE profile accepts the corresponding MIPS32BE R2/o32/soft-float tuple, the same validated MIPS16 ASE fields, ET_EXEC linkage, and /lib/ld-musl-mips-sf.so.1. Both require their matching extracted firmware sysroot. Other ASE values, PIE/ET_DYN targets, unrelated soft-float dynamic tuples, and MIPS64 remain non-executable unless separately validated. This evidence does not establish compatibility with arbitrary router firmware.

For MIPS16BE, the existing pinned MIPS32BE QEMU runner was tested directly; a separate runner build was not needed. AFL++ commit c340a022e2546488c15f85593d0f37e30eeaab3 and QemuAFL commit ef1cd9a8cb1522c918faab42805216f9a4054dda instrumented the validated binary with stable repeated showmap output. Runner SHA256: 550b82cf8eda89d41d4e5d4b60cba35e722c30456584768d965f5a04298034cb. Its existing manifest does not advertise this dynamic MIPS16 tuple; the launcher permits reuse only through a profile-level compatibility record that pins this exact runner hash, revisions, base manifest capability, endian and QEMU CPU target. The runner and its manifest are not modified.

### Resolve and launch a single binary (outside run.sh)

    python3 harness/architecture/resolve.py /path/to/target --json
    python3 harness/architecture/fuzz.py --target /path/to/target --input-dir /tmp/seeds --output-dir /tmp/new-campaign --afl-path /path/to/isolated/AFLplusplus --duration 15 --timeout-ms 1000

For dynamic MIPS32LE, supply the validated sysroot explicitly:

    python3 harness/architecture/fuzz.py --target /path/to/dynamic-mipsel --input-dir /tmp/seeds --output-dir /tmp/new-campaign --afl-path /path/to/mips32le/AFLplusplus --sysroot /usr/mipsel-linux-gnu

For the validated dynamic MIPS32BE MIPS16 tuple, use its matching runner and firmware sysroot:

    SAPTANG_MIPS32BE_SYSROOT=/path/to/extracted/root python3 harness/architecture/fuzz.py --target /path/to/dynamic-mips16-mips --input-dir /tmp/seeds --output-dir /tmp/new-campaign --afl-path /path/to/mips32be/AFLplusplus --sysroot /path/to/extracted/root

The launcher validates the interpreter, dynamic dependencies, ABI, byte order, and runtime library paths before dry-run or launch. It rejects unresolved dependencies, unsafe symlinks, and target RPATH/RUNPATH values outside supported search paths. The validated MIPS32BE MIPS16 profile requires the matching big-endian firmware sysroot through SAPTANG_MIPS32BE_SYSROOT; other dynamic MIPS32BE configurations remain unsupported.

A target using a filename argument must use file-input mode and exactly one @@ placeholder; stdin remains the default:

    python3 harness/architecture/fuzz.py --target /path/to/target --input-dir /tmp/seeds --output-dir /tmp/new-campaign --afl-path /path/to/runner --input-mode file --target-arg @@

### External validation script (multi-arch)

Run the unit suite:

    PYTHONDONTWRITEBYTECODE=1 python3 -m unittest discover -s harness/architecture/tests -p 'test_*.py' -v

The external validation builds static LE Release 1 and LE/BE Release 2 targets in a fresh artifact directory, checks direct QEMU and AFL++ coverage, exercises MIPS crash replay, verifies file input, and runs the existing ARM HTTPD persistent regression. The safe output directory must not already exist:

    install -d -m 700 /tmp/saptang-lp03-bonus1-validation
    PYTHONDONTWRITEBYTECODE=1 python3 harness/architecture/tests/validate_integration.py --arm-afl-path /home/linux/interiit/AFLplusplus --arm-sysroot /home/linux/interiit/harness-work/work/root --mips-afl-path /path/to/mips32le/AFLplusplus --mipsbe-afl-path /path/to/mips32be/AFLplusplus --artifacts-dir /tmp/saptang-lp03-bonus1-validation/new-run

Dynamic ET_EXEC and PIE validation uses the MIPS32LE sysroot above. FP64 validation intentionally demonstrates that system QEMU can run the target but this pinned AFL++ QEMU runner cannot; it remains non-executable. A smoke campaign does not establish firmware compatibility.
